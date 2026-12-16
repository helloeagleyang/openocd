// SPDX-License-Identifier: GPL-2.0-or-later
/* HPM Prober RISC-V debug and raw JTAG tunnels over USB. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <jtag/adapter.h>
#include <jtag/interface.h>
#include <jtag/commands.h>
#include <jtag/swd.h>
#include <target/arm_adi_v5.h>
#include <helper/time_support.h>
#include <helper/binarybuffer.h>
#include <target/riscv/debug_defines.h>
#include "bitbang.h"
#include "libusb_helper.h"

enum hpm_prober_feature {
	HPM_PROBER_FEATURE_SBA,
	HPM_PROBER_FEATURE_PROGBUF,
	HPM_PROBER_FEATURE_ABSTRACT,
	HPM_PROBER_FEATURE_COUNT,
};

#define HPM_MAX_PAYLOAD 8180
#define HPM_FRAME_HEADER 8U
/* Round the USB read buffer up to a whole packet at both supported speeds. */
#define HPM_USB_READ_BYTES 8192U
#define HPM_TRANSPORT_RECORD_BYTES 24U
#define HPM_EP_OUT 0x02
#define HPM_EP_IN 0x81
#define HPM_RAW_LEGACY_BITS 2048
#define HPM_RAW_BITS 3584
#define HPM_RAW_SAMPLES HPM_RAW_LEGACY_BITS
#define HPM_JTAG_INFO_BYTES 10U
#define HPM_SEQUENCE_CLOCK_BITMAP_BYTES 16U
#define HPM_SEQUENCE_CLOCK_MAX_MHZ 100U
#define HPM_JTAG_CAP_PACKED_TMS_TDI (1U << 0)
#define HPM_JTAG_CAP_SEQUENCE_FREQUENCIES (1U << 4)

static struct libusb_device_handle *device;
static unsigned int packet_size;
static unsigned int max_payload = HPM_MAX_PAYLOAD;
static unsigned int max_response_payload = HPM_MAX_PAYLOAD;
static unsigned int raw_max_bits = HPM_RAW_LEGACY_BITS;
static int failure;
static int actual_khz = 1000;
static uint32_t configured_hz;
static uint8_t transport_type = 1;
static bool wch_from_sdi;
static bool wch_switched_from_sdi;
static uint8_t arm_bypass_ir;
static uint32_t arm_select;
static bool arm_select_valid;
static uint64_t arm_bulk_ram_start, arm_bulk_ram_end;

static bool hpm_uses_wch(void)
{
	return transport_type == 5 || transport_type == 6;
}
static bool configured;
static bool raw_mode;
static bool raw_packed_supported;
static bool raw_sequence_supported;
static bool usb_pipeline_enabled;
static bool dmi_batch_enabled;
static bool dmi_batch_configured;
static bool feature_enabled[HPM_PROBER_FEATURE_COUNT] = {true, true, true};
static const char *const feature_names[HPM_PROBER_FEATURE_COUNT] = {
	"sba", "progbuf", "abstract"
};
static uint32_t firmware_capabilities[2];
static bool capabilities_known[2];

static uint16_t next_request_tag;
static uint16_t reply_tags[2];
static unsigned int reply_head, reply_count;

static uint8_t hpm_wire_tunnel(uint8_t tunnel)
{
	return tunnel == 2 && transport_type == 2 ? 5 : tunnel;
}

static int hpm_prober_send(uint8_t tunnel, const uint8_t *payload, unsigned int size)
{
	uint8_t frame[HPM_FRAME_HEADER + HPM_MAX_PAYLOAD];
	int transferred;
	if (!size || size - 1 > max_payload || failure || !device || reply_count == ARRAY_SIZE(reply_tags))
		return ERROR_FAIL;
	if (++next_request_tag == 0)
		next_request_tag = 1;
	frame[0] = hpm_wire_tunnel(tunnel);
	frame[1] = 0;
	buf_set_u32(frame + 2, 0, 16, next_request_tag);
	const bool padded = size > 12 && tunnel == 1 &&
		(payload[0] == 0x13 || payload[0] == 0x1f || payload[0] == 0x28 || payload[0] == 0x2f);
	const unsigned int body = size - 1 + padded;
	if (body > max_payload)
		return ERROR_FAIL;
	buf_set_u32(frame + 4, 0, 16, body);
	frame[6] = payload[0];
	frame[7] = 0;
	if (padded) {
		memcpy(frame + HPM_FRAME_HEADER, payload + 1, 11);
		frame[HPM_FRAME_HEADER + 11] = 0;
		memcpy(frame + HPM_FRAME_HEADER + 12, payload + 12, size - 12);
	} else {
		memcpy(frame + HPM_FRAME_HEADER, payload + 1, size - 1);
	}
	const int length = body + HPM_FRAME_HEADER;
	int ret = jtag_libusb_bulk_write(device, HPM_EP_OUT, (char *)frame, length,
		LIBUSB_TIMEOUT_MS, &transferred);
	if (ret != ERROR_OK || transferred != length)
		goto io_error;
	if (packet_size && length % packet_size == 0) {
		ret = jtag_libusb_bulk_write(device, HPM_EP_OUT, (char *)frame, 0,
			LIBUSB_TIMEOUT_MS, &transferred);
		if (ret != ERROR_OK)
			goto io_error;
	}
	reply_tags[(reply_head + reply_count) % ARRAY_SIZE(reply_tags)] = next_request_tag;
	reply_count++;
	return ERROR_OK;
io_error:
	LOG_ERROR("hpm_probex: USB write failed or was short; reconnect the probe");
	failure = 1;
	return ERROR_FAIL;
}

static int hpm_prober_receive(uint8_t tunnel, uint8_t opcode, uint8_t *reply, unsigned int *reply_size)
{
	uint8_t frame[HPM_USB_READ_BYTES];
	unsigned int received = 0;
	unsigned int expected = HPM_FRAME_HEADER;
	do {
		int transferred;
		int ret = jtag_libusb_bulk_read(device, HPM_EP_IN, (char *)frame + received,
				sizeof(frame) - received, LIBUSB_TIMEOUT_MS, &transferred);
		if (ret != ERROR_OK || transferred <= 0)
			goto io_error;
		received += transferred;
		if (received >= HPM_FRAME_HEADER)
			expected = HPM_FRAME_HEADER + buf_get_u32(frame + 4, 0, 16);
	} while (received < expected && expected <= HPM_FRAME_HEADER + max_response_payload);
	const unsigned int body = expected - HPM_FRAME_HEADER;
	if (expected != received || body > max_response_payload)
		goto malformed;
	const uint8_t status = frame[7];
	if (!reply_count || buf_get_u32(frame + 2, 0, 16) != reply_tags[reply_head] ||
			frame[0] != hpm_wire_tunnel(tunnel) || frame[6] != opcode ||
			status > 0x0f || frame[1] != (status ? 5 : 1))
		goto malformed;
	reply_head = (reply_head + 1U) % ARRAY_SIZE(reply_tags);
	reply_count--;
	if (status != 0) {
		if (tunnel == 3 && opcode == 0x02 && status == 4)
			return ERROR_WAIT;
		LOG_ERROR("hpm_probex: tunnel 0x%02x opcode 0x%02x returned status 0x%02x", tunnel, opcode, status);
		return ERROR_FAIL;
	}
	if (body + 2 > *reply_size)
		goto malformed;
	reply[0] = opcode;
	reply[1] = status;
	memcpy(reply + 2, frame + HPM_FRAME_HEADER, body);
	*reply_size = body + 2;
	if (tunnel == 1 && opcode == 1 && *reply_size >= 27) {
		firmware_capabilities[0] = buf_get_u32(reply + 9, 0, 32);
		firmware_capabilities[1] = *reply_size >= 31 ? buf_get_u32(reply + 27, 0, 32) : 0;
		capabilities_known[0] = true;
		capabilities_known[1] = true;
	}
	return ERROR_OK;
malformed:
	LOG_ERROR("hpm_probex: malformed V2 response; reconnect the probe");
	failure = 1;
	return ERROR_FAIL;
io_error:
	LOG_ERROR("hpm_probex: USB read failed or was short; reconnect the probe");
	failure = 1;
	return ERROR_FAIL;
}

static int hpm_prober_exchange(uint8_t tunnel, const uint8_t *payload, unsigned int size,
		uint8_t *reply, unsigned int *reply_size)
{
	if (hpm_prober_send(tunnel, payload, size) != ERROR_OK)
		return ERROR_FAIL;
	return hpm_prober_receive(tunnel, payload[0], reply, reply_size);
}

static int hpm_read_idcode(uint32_t *id)
{
	if (hpm_uses_wch())
		return ERROR_NOT_IMPLEMENTED;
	uint8_t req = 1, rep[64];
	unsigned int n = sizeof(rep);
	if (hpm_prober_exchange(1, &req, 1, rep, &n) != ERROR_OK || n < 27) {
		return ERROR_FAIL;
	}
	*id = buf_get_u32(rep + 13, 0, 32);
	return ERROR_OK;
}

static int hpm_dtmcs(uint32_t out, uint32_t *in)
{
	if (hpm_uses_wch()) {
		/* OpenOCD's RISC-V layer uses this to choose its Debug 0.13 DMI
		 * implementation. WCH has neither a JTAG DTMCS nor sticky DTM status. */
		if (out && out != DTM_DTMCS_DMIRESET)
			return ERROR_NOT_IMPLEMENTED;
		if (in)
			*in = 1U | (7U << 4);
		return ERROR_OK;
	}

	uint8_t req = out ? 2 : 1, rep[64];
	unsigned int n = sizeof(rep), offset = out ? 2 : 17;
	if (out && out != DTM_DTMCS_DMIRESET) {
		return ERROR_NOT_IMPLEMENTED;
	}
	if (hpm_prober_exchange(1, &req, 1, rep, &n) != ERROR_OK || n < offset + 4) {
		return ERROR_FAIL;
	}
	if (in) {
		*in = buf_get_u32(rep + offset, 0, 32);
	}
	return ERROR_OK;
}

static int hpm_dmi(bool write, uint32_t address, uint32_t *data)
{
	uint8_t req[9] = {write ? 0x04 : 0x03}, rep[8];
	unsigned int n = sizeof(rep);
	buf_set_u32(req + 1, 0, 32, address);
	buf_set_u32(req + 5, 0, 32, *data);
	if (hpm_prober_exchange(1, req, write ? 9 : 5, rep, &n) != ERROR_OK || (!write && n < 6)) {
		return ERROR_FAIL;
	}
	if (!write) {
		*data = buf_get_u32(rep + 2, 0, 32);
	}
	return ERROR_OK;
}

static int hpm_select_hart(uint32_t hartid)
{
	uint8_t req[5] = {0x06}, rep[16];
	unsigned int n = sizeof(rep);
	buf_set_u32(req + 1, 0, 32, hartid);
	if (hpm_prober_exchange(1, req, sizeof(req), rep, &n) != ERROR_OK || n != 11 ||
			buf_get_u32(rep + 2, 0, 32) != hartid) {
		return ERROR_FAIL;
	}
	return ERROR_OK;
}

static int hpm_query_capabilities(uint32_t *supported, uint32_t *enabled)
{
	uint8_t req = 1, rep[64];
	unsigned int n = sizeof(rep);
	*supported = 0;
	*enabled = 0;
	if (feature_enabled[HPM_PROBER_FEATURE_SBA]) {
		*enabled |= ADAPTER_CAP_RISCV_MEMORY_SBA;
	}
	if (feature_enabled[HPM_PROBER_FEATURE_PROGBUF]) {
		*enabled |= ADAPTER_CAP_RISCV_MEMORY_PROGBUF;
	}
	if (feature_enabled[HPM_PROBER_FEATURE_ABSTRACT]) {
		*enabled |= ADAPTER_CAP_RISCV_MEMORY_ABSTRACT;
	}
	if (hpm_prober_exchange(1, &req, 1, rep, &n) != ERROR_OK) {
		return ERROR_FAIL;
	}
	if (n >= 13) {
		uint32_t word = buf_get_u32(rep + 9, 0, 32);
		if (word & (1U << 30)) {
			*supported |= ADAPTER_CAP_RISCV_MEMORY_SBA;
		}
		if (word & (1U << 19)) {
			*supported |= ADAPTER_CAP_RISCV_MEMORY_PROGBUF;
		}
	}
	if (n >= 31 &&
			(buf_get_u32(rep + 27, 0, 32) & (1U << 8))) {
		*supported |= ADAPTER_CAP_RISCV_MEMORY_ABSTRACT;
	}
	return ERROR_OK;
}

static const struct adapter_capability_ops hpm_capabilities = {
	.query = hpm_query_capabilities,
};

#define HPM_JTAG_CAP_DR41_BATCH (1U << 5)
#define HPM_JTAG_DR41_ALL_CLOCKS_MINOR 4U
#define HPM_DR41_BATCH_MAX 256U
#define HPM_PACKED_DR41_MAX 512U
#define HPM_PACKED_DR41_CLOCKS 32768U
#define HPM_DR41_REQUEST_SIZE 8U
#define HPM_DR41_CAPTURE_SIZE 6U
#define HPM_DR41_MAX_IDLE 512U
/* Three clocks into Shift-DR, 41 shifts (last exits), two back to Idle. */
#define HPM_DR41_SCAN_CLOCKS (3U + 41U + 2U)

static bool dr41_batch_enabled = true;
static bool dr41_batch_supported;
static bool sequence_queue_enabled = true;
static unsigned int sequence_max_clocks = HPM_RAW_LEGACY_BITS;
static unsigned int packed_max_clocks = HPM_RAW_LEGACY_BITS;

static unsigned int hpm_packed_clock_limit(void)
{
	const unsigned int max_clocks = transport_type == 2 ? sequence_max_clocks : packed_max_clocks;
	return MIN(max_clocks, MIN((max_payload - 4U) * 4U, (max_response_payload - 2U) * 8U));
}

/* Packed cycles work on either link. Prefer the compact firmware opcode
 * on four-wire JTAG when present; Lite can batch DR41 using raw 0x02. */
static bool hpm_use_packed_dr41(void)
{
	return transport_type == 2 || !dr41_batch_supported;
}

static bool hpm_dr41_enabled(void)
{
	bool supported = hpm_use_packed_dr41() ?
		raw_sequence_supported && raw_packed_supported &&
			hpm_packed_clock_limit() >= HPM_DR41_BATCH_MAX * HPM_DR41_SCAN_CLOCKS :
		dr41_batch_supported && max_payload >= 4 + HPM_DR41_BATCH_MAX * HPM_DR41_REQUEST_SIZE;
	return configured && dr41_batch_enabled && sequence_queue_enabled && supported &&
		tap_get_tms_path(TAP_IDLE, TAP_DRSHIFT) == 1 &&
		tap_get_tms_path_len(TAP_IDLE, TAP_DRSHIFT) == 3 &&
		tap_get_tms_path(TAP_DRSHIFT, TAP_IDLE) == 3 &&
		tap_get_tms_path_len(TAP_DRSHIFT, TAP_IDLE) == 3;
}

static int hpm_query_raw_capabilities(uint32_t *supported, uint32_t *enabled)
{
	const bool compact = hpm_dr41_enabled();
	const bool cjtag_sequences = configured && transport_type == 2 && raw_sequence_supported &&
		sequence_queue_enabled;
	const bool batch_reads = dmi_batch_configured ? dmi_batch_enabled : (compact || cjtag_sequences);
	*supported = ADAPTER_CAP_RISCV_DMI_READ_BATCH;
	*enabled = batch_reads ? ADAPTER_CAP_RISCV_DMI_READ_BATCH : 0;
	if (transport_type == 1) {
		*supported |= ADAPTER_CAP_RISCV_PROGBUF_CHECK_EACH;
		*enabled |= ADAPTER_CAP_RISCV_PROGBUF_CHECK_EACH;
	}
	if (compact) {
		*supported |= ADAPTER_CAP_RISCV_DR41_BATCH;
		*enabled |= ADAPTER_CAP_RISCV_DR41_BATCH;
		if (transport_type == 1 && hpm_use_packed_dr41() &&
				hpm_packed_clock_limit() >= HPM_PACKED_DR41_MAX * HPM_DR41_SCAN_CLOCKS) {
			*supported |= ADAPTER_CAP_RISCV_DR41_LONG_BATCH;
			*enabled |= ADAPTER_CAP_RISCV_DR41_LONG_BATCH;
		}
	}
	return ERROR_OK;
}

static const struct adapter_capability_ops hpm_raw_capabilities = {
	.query = hpm_query_raw_capabilities,
};

static int hpm_memory(enum riscv_direct_memory_method method, uint64_t address,
		uint32_t size, uint32_t count, uint8_t *read_buffer, const uint8_t *write_buffer)
{
	uint8_t req[HPM_MAX_PAYLOAD], rep[HPM_MAX_PAYLOAD];
	bool read = read_buffer != NULL;
	if (!size || max_payload <= 12 || (max_payload - 12) / size == 0) {
		return ERROR_FAIL;
	}
	while (count) {
		uint32_t n = MIN(count, MIN(8176U, max_payload - 12) / size);
		unsigned int length = n * size, reply_size = sizeof(rep);
		memset(req, 0, 12);
		switch (method) {
		case RISCV_DIRECT_SBA:
			req[0] = read ? 0x27 : 0x28;
			break;
		case RISCV_DIRECT_PROGBUF:
			req[0] = read ? 0x1e : 0x1f;
			break;
		case RISCV_DIRECT_ABSTRACT:
			req[0] = read ? 0x2e : 0x2f;
			break;
		default:
			return ERROR_FAIL;
		}
		req[1] = size;
		buf_set_u32(req + 2, 0, 16, n);
		buf_set_u64(req + 4, 0, 64, address);
		if (!read) {
			memcpy(req + 12, write_buffer, length);
		}
		if (hpm_prober_exchange(1, req, read ? 12 : 12 + length, rep, &reply_size) != ERROR_OK ||
				(read ? reply_size != length + 2 : reply_size != 2)) {
			return ERROR_FAIL;
		}
		if (read) {
			memcpy(read_buffer, rep + 2, length);
			read_buffer += length;
		} else {
			write_buffer += length;
		}
		address += length;
		count -= n;
		keep_alive();
	}
	return ERROR_OK;
}

static const struct riscv_debug_ops hpm_riscv_debug_ops = {
	.dtmcs = hpm_dtmcs, .dmi = hpm_dmi, .select_hart = hpm_select_hart,
	.memory = hpm_memory,
};

static uint8_t raw_cycles[HPM_RAW_BITS / 4];
static uint8_t raw_capture[HPM_RAW_BITS];
static uint8_t raw_samples[HPM_RAW_SAMPLES];
static unsigned int raw_bits, raw_samples_head, raw_samples_count;
static bool raw_pending_sample, raw_has_capture, raw_failed;

static void hpm_packed_symbol(uint8_t *cycles, unsigned int clock, unsigned int symbol)
{
	cycles[clock / 4] |= symbol << (2 * (clock % 4));
}

static int hpm_exchange_packed(uint8_t *request, unsigned int clocks, uint8_t *reply, unsigned int capacity)
{
	request[0] = 0x02;
	request[1] = 0;
	buf_set_u32(request + 2, 0, 16, clocks);
	if (hpm_prober_exchange(2, request, 4 + DIV_ROUND_UP(clocks, 4), reply, &capacity) != ERROR_OK ||
			capacity != 4 + DIV_ROUND_UP(clocks, 8) || buf_get_u32(reply + 2, 0, 16) != clocks)
		return ERROR_FAIL;
	return ERROR_OK;
}

static int hpm_raw_flush_packed(void)
{
	uint8_t req[4 + sizeof(raw_cycles)];
	uint8_t rep[4 + HPM_RAW_BITS / 8];
	memcpy(req + 4, raw_cycles, (raw_bits + 3) / 4);
	if (hpm_exchange_packed(req, raw_bits, rep, sizeof(rep)) != ERROR_OK) {
		goto fail;
	}
	for (unsigned int i = 0; i < raw_bits; i++) {
		if (raw_capture[i]) {
			if (raw_samples_count == HPM_RAW_SAMPLES) {
				goto fail;
			}
			raw_samples[raw_samples_count++] = (rep[4 + i / 8] >> (i % 8)) & 1;
		}
	}
	return ERROR_OK;
fail:
	return ERROR_FAIL;
}

static int hpm_raw_flush_sequence(void)
{
	unsigned int bit = 0;
	while (bit < raw_bits) {
		uint8_t req[2 + HPM_RAW_BITS * 2] = {0x07, 0};
		uint8_t rep[2 + HPM_RAW_BITS];
		unsigned int starts[255];
		uint8_t lengths[255];
		unsigned int req_size = 2, rep_size = 2;
		unsigned int start_count = 0;
		while (bit < raw_bits && start_count < 255) {
			unsigned int start = bit;
			bool tms = (raw_cycles[bit / 4] >> ((bit % 4) * 2 + 1)) & 1;
			bool capture = raw_capture[bit];
			unsigned int count = 1;
			while (count < 64 && start + count < raw_bits) {
				unsigned int next = start + count;
				bool next_tms = (raw_cycles[next / 4] >> ((next % 4) * 2 + 1)) & 1;
				if (next_tms != tms || (bool)raw_capture[next] != capture) {
					break;
				}
				count++;
			}
			unsigned int bytes = (count + 7) / 8;
			if (req_size + 1 + bytes > max_payload ||
					rep_size + (capture ? bytes : 0) > max_payload) {
				break;
			}
			starts[start_count] = start;
			lengths[start_count++] = count;
			req[req_size++] = (count == 64 ? 0 : count) |
					(tms ? 0x40 : 0) | (capture ? 0x80 : 0);
			memset(req + req_size, 0, bytes);
			for (unsigned int i = 0; i < count; i++) {
				unsigned int source = start + i;
				unsigned int tdi = (raw_cycles[source / 4] >>
						((source % 4) * 2)) & 1;
				req[req_size + i / 8] |= tdi << (i % 8);
			}
			req_size += bytes;
			if (capture) {
				rep_size += bytes;
			}
			bit += count;
		}
		if (!start_count) {
			return ERROR_FAIL;
		}
		req[1] = start_count;
		unsigned int n = sizeof(rep);
		if (hpm_prober_exchange(2, req, req_size, rep, &n) != ERROR_OK ||
				n != rep_size) {
			return ERROR_FAIL;
		}
		unsigned int response = 2;
		for (unsigned int sequence = 0; sequence < start_count; sequence++) {
			unsigned int start = starts[sequence];
			if (!raw_capture[start]) {
				continue;
			}
			unsigned int count = lengths[sequence];
			if (raw_samples_count + count > HPM_RAW_SAMPLES) {
				return ERROR_FAIL;
			}
			for (unsigned int i = 0; i < count; i++) {
				raw_samples[raw_samples_count++] =
						(rep[response + i / 8] >> (i % 8)) & 1;
			}
			response += (count + 7) / 8;
		}
	}
	return ERROR_OK;
}

static int hpm_raw_flush(void)
{
	if (raw_failed) {
		return ERROR_FAIL;
	}
	if (!raw_bits) {
		return ERROR_OK;
	}
	int result = raw_sequence_supported ? hpm_raw_flush_sequence() : hpm_raw_flush_packed();
	if (result != ERROR_OK) {
		raw_failed = true;
	} else {
		raw_bits = 0;
		raw_has_capture = false;
	}
	return result;
}

static int hpm_raw_write(int tck, int tms, int tdi)
{
	if (raw_failed) {
		return ERROR_FAIL;
	}
	if (!tck) {
		return ERROR_OK;
	}
	/* Keep common write batches below the 255-record sequence limit. */
	unsigned int bits = raw_sequence_supported && !raw_has_capture ?
		HPM_RAW_BITS : HPM_RAW_LEGACY_BITS;
	unsigned int limit = MIN(bits, MIN(raw_max_bits, (max_payload - 4) * 4));
	if (raw_bits >= limit && hpm_raw_flush() != ERROR_OK) {
		return ERROR_FAIL;
	}
	unsigned int bit = raw_bits++;
	if (bit % 4 == 0) {
		raw_cycles[bit / 4] = 0;
	}
	hpm_packed_symbol(raw_cycles, bit, (tdi & 1) | ((tms & 1) << 1));
	raw_capture[bit] = raw_pending_sample;
	raw_has_capture |= raw_pending_sample;
	raw_pending_sample = false;
	return ERROR_OK;
}

static int hpm_raw_sample(void)
{
	if (raw_failed) {
		return ERROR_FAIL;
	}
	raw_pending_sample = true;
	return ERROR_OK;
}

static enum bb_value hpm_raw_read_sample(void)
{
	if (hpm_raw_flush() != ERROR_OK || raw_samples_head == raw_samples_count) {
		return BB_ERROR;
	}
	enum bb_value value = raw_samples[raw_samples_head++] ? BB_HIGH : BB_LOW;
	if (raw_samples_head == raw_samples_count) {
		raw_samples_head = 0;
		raw_samples_count = 0;
	}
	return value;
}

static int hpm_raw_sleep(unsigned int microseconds)
{
	if (hpm_raw_flush() != ERROR_OK) {
		return ERROR_FAIL;
	}
	jtag_sleep(microseconds);
	return ERROR_OK;
}

static const struct bitbang_interface hpm_raw_bitbang = {
	.buf_size = HPM_RAW_SAMPLES,
	.defer_scan_readback = true,
	.sample = hpm_raw_sample,
	.read_sample = hpm_raw_read_sample,
	.write = hpm_raw_write,
	.sleep = hpm_raw_sleep,
	.flush = hpm_raw_flush,
};

static int hpm_tap_reset(void)
{
	/* Reacquiring either firmware transport performs a physical TAP reset. */
	if (!configured || !configured_hz) {
		return ERROR_FAIL;
	}
	uint32_t hz = configured_hz;
	uint8_t req[] = { 0x21, transport_type, 0, 0, 0, hz, hz >> 8, hz >> 16, hz >> 24 };
	uint8_t rep[14];
	unsigned int n = sizeof(rep);
	if (hpm_prober_exchange(0, req, sizeof(req), rep, &n) != ERROR_OK ||
			n != sizeof(rep) || rep[2] != transport_type ||
			buf_get_u32(rep + 10, 0, 32) != hz) {
		return ERROR_FAIL;
	}
	memset(capabilities_known, 0, sizeof(capabilities_known));
	return ERROR_OK;
}

/* Encode JTAG queue commands directly into existing sequence records. */
#define HPM_SEQUENCE_RECORDS 255U
#define HPM_SEQUENCE_CLOCKS (HPM_SEQUENCE_RECORDS * 64U)

struct hpm_sequence_capture {
	uint8_t *buffer;
	unsigned int bit_offset;
	unsigned int bits;
};

struct hpm_sequence_packet {
	uint8_t request[HPM_MAX_PAYLOAD];
	struct hpm_sequence_capture captures[HPM_SEQUENCE_RECORDS];
	unsigned int length;
	unsigned int reply_length;
	unsigned int clocks;
	unsigned int records;
	unsigned int last_offset;
	unsigned int last_bits;
};

#define HPM_SEQUENCE_PIPELINE_DEPTH 2U

/* The firmware sends responses in request order. Keep the scan-field
 * destinations with each request until its own response has arrived. */
static struct hpm_sequence_packet sequence_packets[HPM_SEQUENCE_PIPELINE_DEPTH];
static unsigned int sequence_head;
static unsigned int sequence_pending;

static struct hpm_sequence_packet *hpm_sequence_build_packet(void)
{
	return &sequence_packets[(sequence_head + sequence_pending) % HPM_SEQUENCE_PIPELINE_DEPTH];
}

static void hpm_sequence_reset_packet(void)
{
	struct hpm_sequence_packet *packet = hpm_sequence_build_packet();
	packet->request[0] = 7;
	packet->request[1] = 0;
	packet->length = 2;
	packet->reply_length = 2;
	packet->clocks = 0;
	packet->records = 0;
	packet->last_offset = 0;
	packet->last_bits = 0;
}

static int hpm_sequence_fail(void)
{
	/* A submitted successor may already have clocked the TAP. Do not
	 * reuse the USB session or replay a scan whose completion is unknown. */
	if (sequence_pending)
		failure = 1;
	sequence_head = 0;
	sequence_pending = 0;
	hpm_sequence_reset_packet();
	raw_failed = true;
	return ERROR_FAIL;
}

static int hpm_sequence_receive(void)
{
	const struct hpm_sequence_packet *packet = &sequence_packets[sequence_head];
	uint8_t response[HPM_MAX_PAYLOAD];
	unsigned int length = sizeof(response);
	if (hpm_prober_receive(2, packet->request[0], response, &length) != ERROR_OK ||
			length != packet->reply_length)
		return hpm_sequence_fail();

	unsigned int offset = 2;
	for (unsigned int i = 0; i < packet->records; i++) {
		const struct hpm_sequence_capture *capture = &packet->captures[i];
		if (!capture->buffer)
			continue;
		bit_copy(capture->buffer, capture->bit_offset, response + offset, 0, capture->bits);
		offset += (capture->bits + 7U) / 8U;
	}
	sequence_head = (sequence_head + 1U) % HPM_SEQUENCE_PIPELINE_DEPTH;
	sequence_pending--;
	return ERROR_OK;
}

static int hpm_sequence_submit(void)
{
	struct hpm_sequence_packet *packet = hpm_sequence_build_packet();
	if (!packet->records)
		return ERROR_OK;

	packet->request[1] = packet->records;
	if (hpm_prober_send(2, packet->request, packet->length) != ERROR_OK)
		return hpm_sequence_fail();
	sequence_pending++;
	unsigned int depth = usb_pipeline_enabled ? HPM_SEQUENCE_PIPELINE_DEPTH : 1U;
	if (sequence_pending == depth && hpm_sequence_receive() != ERROR_OK)
		return ERROR_FAIL;
	hpm_sequence_reset_packet();
	return ERROR_OK;
}

static int hpm_sequence_flush(void)
{
	if (hpm_sequence_submit() != ERROR_OK)
		return ERROR_FAIL;
	while (sequence_pending) {
		if (hpm_sequence_receive() != ERROR_OK)
			return ERROR_FAIL;
	}
	return ERROR_OK;
}

/* Append constant-TMS clocks. TDI and TDO bit offsets refer to field data. */
static int hpm_sequence_append(bool tms, const uint8_t *out, unsigned int out_offset,
		uint8_t *in, unsigned int in_offset, unsigned int bits)
{
	while (bits) {
		struct hpm_sequence_packet *packet = hpm_sequence_build_packet();
		if (packet->clocks == sequence_max_clocks) {
			if (hpm_sequence_submit() != ERROR_OK)
				return ERROR_FAIL;
			continue;
		}
		unsigned int budget = sequence_max_clocks - packet->clocks;
		bool merge = !in && packet->records && packet->last_bits < 64U &&
			(packet->request[packet->last_offset] & 0xc0U) == (tms ? 0x40U : 0U);
		unsigned int room = merge ? 64U - packet->last_bits : 64U;
		unsigned int count = MIN(bits, MIN(room, budget));
		unsigned int old_bits = merge ? packet->last_bits : 0;
		unsigned int old_bytes = (old_bits + 7U) / 8U;
		unsigned int new_bytes = (old_bits + count + 7U) / 8U;
		unsigned int added = (merge ? 0U : 1U) + new_bytes - old_bytes;
		unsigned int capture_bytes = in ? (count + 7U) / 8U : 0U;
		if ((!merge && packet->records == HPM_SEQUENCE_RECORDS) ||
				packet->length + added > max_payload ||
				packet->reply_length + capture_bytes > max_payload) {
			if (hpm_sequence_submit() != ERROR_OK)
				return ERROR_FAIL;
			continue;
		}
		if (!merge) {
			packet->last_offset = packet->length++;
			packet->last_bits = 0;
			packet->captures[packet->records++] = (struct hpm_sequence_capture){
				.buffer = in, .bit_offset = in_offset, .bits = count,
			};
		}
		memset(packet->request + packet->length, 0, new_bytes - old_bytes);
		if (out)
			bit_copy(packet->request + packet->last_offset + 1U, old_bits, out, out_offset, count);
		packet->length += new_bytes - old_bytes;
		packet->last_bits += count;
		packet->request[packet->last_offset] =
			(packet->last_bits == 64U ? 0U : packet->last_bits) |
			(tms ? 0x40U : 0U) | (in ? 0x80U : 0U);
		packet->reply_length += capture_bytes;
		packet->clocks += count;
		out_offset += count;
		in_offset += count;
		bits -= count;
	}
	return ERROR_OK;
}

static int hpm_sequence_tms(const uint8_t *bits, unsigned int count)
{
	/* TMS runs are short in state moves, but an explicit TMS command can be long. */
	for (unsigned int i = 0; i < count;) {
		bool tms = (bits[i / 8U] >> (i % 8U)) & 1U;
		unsigned int start = i++;
		while (i < count && ((bits[i / 8U] >> (i % 8U)) & 1U) == (unsigned int)tms)
			i++;
		if (hpm_sequence_append(tms, NULL, 0, NULL, 0, i - start) != ERROR_OK)
			return ERROR_FAIL;
	}
	return ERROR_OK;
}

static int hpm_sequence_move(enum tap_state state, bool force)
{
	if (tap_get_state() == state && !force)
		return ERROR_OK;
	uint8_t path = tap_get_tms_path(tap_get_state(), state);
	int count = tap_get_tms_path_len(tap_get_state(), state);
	if (count < 0 || count > 8 || hpm_sequence_tms(&path, count) != ERROR_OK)
		return ERROR_FAIL;
	tap_set_state(state);
	return ERROR_OK;
}

static int hpm_sequence_scan(struct scan_command *scan)
{
	unsigned int last = scan->num_fields;
	while (last && !scan->fields[last - 1U].num_bits)
		last--;
	if (!last)
		return ERROR_OK;
	if (!tap_is_state_stable(scan->end_state))
		return ERROR_FAIL;
	enum tap_state shift = scan->ir_scan ? TAP_IRSHIFT : TAP_DRSHIFT;
	if (hpm_sequence_move(shift, false) != ERROR_OK)
		return ERROR_FAIL;
	tap_set_end_state(scan->end_state);
	for (unsigned int i = 0; i < last; i++) {
		struct scan_field *field = &scan->fields[i];
		unsigned int bits = field->num_bits;
		if (!bits)
			continue;
		bool final = i == last - 1U && scan->end_state != shift;
		unsigned int low = bits - (final ? 1U : 0U);
		if (low && hpm_sequence_append(false, field->out_value, 0,
				field->in_value, 0, low) != ERROR_OK)
			return ERROR_FAIL;
		if (final) {
			if (hpm_sequence_append(true, field->out_value, low,
					field->in_value, low, 1U) != ERROR_OK)
				return ERROR_FAIL;
			/* The first path bit was the scan's final clock. OpenOCD's
			 * path table takes stable states, so derive the remainder
			 * from SHIFT rather than querying the EXIT1 state. */
			uint8_t path = tap_get_tms_path(shift, scan->end_state);
			int count = tap_get_tms_path_len(shift, scan->end_state);
			if (count < 1 || count > 8 || !(path & 1U))
				return ERROR_FAIL;
			path >>= 1U;
			if (hpm_sequence_tms(&path, count - 1U) != ERROR_OK)
				return ERROR_FAIL;
			tap_set_state(scan->end_state);
		}
	}
	return ERROR_OK;
}

static int hpm_sequence_queue(struct jtag_command *queue)
{
	if (raw_failed)
		return ERROR_JTAG_QUEUE_FAILED;
	hpm_sequence_reset_packet();
	for (struct jtag_command *cmd = queue; cmd; cmd = cmd->next) {
		int result = ERROR_OK;
		switch (cmd->type) {
		case JTAG_SCAN:
			result = hpm_sequence_scan(cmd->cmd.scan);
			break;
		case JTAG_RUNTEST:
			if (!tap_is_state_stable(cmd->cmd.runtest->end_state)) {
				result = ERROR_FAIL;
				break;
			}
			result = hpm_sequence_move(TAP_IDLE, false);
			if (result == ERROR_OK)
				result = hpm_sequence_append(false, NULL, 0, NULL, 0,
					cmd->cmd.runtest->num_cycles);
			tap_set_end_state(cmd->cmd.runtest->end_state);
			if (result == ERROR_OK)
				result = hpm_sequence_move(cmd->cmd.runtest->end_state, false);
			break;
		case JTAG_TLR_RESET: {
			enum tap_state end_state = cmd->cmd.statemove->end_state;
			if (!tap_is_state_stable(end_state)) {
				result = ERROR_FAIL;
				break;
			}
			if (transport_type == 2) {
				result = hpm_sequence_flush();
				if (result == ERROR_OK)
					result = hpm_tap_reset();
				if (result != ERROR_OK)
					break;
				/* OScan1 reset and activation leave the physical TAP in Idle.
				 * Driving it into Test-Logic-Reset again drops the link. */
				tap_set_state(TAP_IDLE);
				if (end_state == TAP_RESET)
					end_state = TAP_IDLE;
			}
			tap_set_end_state(end_state);
			result = hpm_sequence_move(end_state, transport_type != 2);
			break;
		}
		case JTAG_PATHMOVE:
			for (unsigned int i = 0; i < cmd->cmd.pathmove->num_states; i++) {
				enum tap_state next = cmd->cmd.pathmove->path[i];
				bool tms;
				if (tap_state_transition(tap_get_state(), false) == next)
					tms = false;
				else if (tap_state_transition(tap_get_state(), true) == next)
					tms = true;
				else {
					result = ERROR_FAIL;
					break;
				}
				result = hpm_sequence_append(tms, NULL, 0, NULL, 0, 1);
				if (result != ERROR_OK)
					break;
				tap_set_state(next);
			}
			if (result == ERROR_OK && !tap_is_state_stable(tap_get_state()))
				result = ERROR_FAIL;
			if (result == ERROR_OK)
				tap_set_end_state(tap_get_state());
			break;
		case JTAG_STABLECLOCKS:
			result = hpm_sequence_append(tap_get_state() == TAP_RESET,
				NULL, 0, NULL, 0, cmd->cmd.stableclocks->num_cycles);
			break;
		case JTAG_TMS:
			result = hpm_sequence_tms(cmd->cmd.tms->bits, cmd->cmd.tms->num_bits);
			break;
		case JTAG_SLEEP:
			result = hpm_sequence_flush();
			if (result == ERROR_OK)
				jtag_sleep(cmd->cmd.sleep->us);
			break;
		case JTAG_RESET:
			break; /* Physical pin assertions are rejected before execution. */
		default:
			result = ERROR_FAIL;
			break;
		}
		if (result != ERROR_OK) {
			hpm_sequence_fail();
			return ERROR_JTAG_QUEUE_FAILED;
		}
	}
	return hpm_sequence_flush() == ERROR_OK ? ERROR_OK : ERROR_JTAG_QUEUE_FAILED;
}

/* The packed-cycle command returns one sample per TMS/TDI pair,
 * including the TAP transitions and Idle clocks. */
static int hpm_packed_dr41_queue(const uint8_t *entries, uint8_t *const *captures, unsigned int count)
{
	uint8_t request[4 + DIV_ROUND_UP(HPM_PACKED_DR41_CLOCKS, 4)] = { 0 };
	uint8_t reply[4 + DIV_ROUND_UP(HPM_PACKED_DR41_CLOCKS, 8)];
	uint16_t offsets[HPM_PACKED_DR41_MAX];
	unsigned int clocks = 0;
	unsigned int limit = hpm_packed_clock_limit();
	for (unsigned int i = 0; i < count; ++i) {
		const uint8_t *entry = entries + i * HPM_DR41_REQUEST_SIZE;
		unsigned int idle = buf_get_u32(entry + HPM_DR41_CAPTURE_SIZE, 0, 16);
		unsigned int scan_clocks = HPM_DR41_SCAN_CLOCKS + idle;
		if (scan_clocks > limit - clocks)
			return ERROR_NOT_IMPLEMENTED;
		hpm_packed_symbol(request + 4, clocks, 2); /* Idle -> Select-DR */
		unsigned int first = clocks + 3;
		offsets[i] = first;
		for (unsigned int bit = 0; bit < 41; ++bit)
			hpm_packed_symbol(request + 4, first + bit, (entry[bit / 8] >> (bit % 8)) & 1);
		hpm_packed_symbol(request + 4, first + 40, 2); /* last shift -> Exit1 */
		hpm_packed_symbol(request + 4, first + 41, 2); /* Exit1 -> Update */
		clocks += scan_clocks;
	}
	if (hpm_exchange_packed(request, clocks, reply, sizeof(reply)) != ERROR_OK) {
		raw_failed = true;
		return ERROR_JTAG_QUEUE_FAILED;
	}
	for (unsigned int i = 0; i < count; ++i)
		if (captures[i])
			bit_copy(captures[i], 0, reply + 4, offsets[i], 41);
	tap_set_end_state(TAP_IDLE);
	LOG_DEBUG("hpm_probex: packed DR41 packet, %u scans, %u clocks", count, clocks);
	return ERROR_OK;
}

/* Match the entire queue before issuing clocks. Idle-to-Idle DR scans
 * return the same captured bits and preserve explicit runtest clocks. */
static int hpm_try_dr41_queue(struct jtag_command *queue)
{
	if (!hpm_dr41_enabled() || tap_get_state() != TAP_IDLE)
		return ERROR_NOT_IMPLEMENTED;
	const bool packed = hpm_use_packed_dr41();
	const unsigned int max_scans = packed && transport_type == 1 ? HPM_PACKED_DR41_MAX : HPM_DR41_BATCH_MAX;
	uint8_t request[4 + HPM_PACKED_DR41_MAX * HPM_DR41_REQUEST_SIZE] = { 0x08 };
	uint8_t response[2 + HPM_DR41_BATCH_MAX * HPM_DR41_CAPTURE_SIZE];
	uint8_t *captures[HPM_PACKED_DR41_MAX];
	unsigned int count = 0;
	for (struct jtag_command *cmd = queue; cmd; cmd = cmd->next) {
		if (cmd->type != JTAG_SCAN || count == max_scans)
			return ERROR_NOT_IMPLEMENTED;
		struct scan_command *scan = cmd->cmd.scan;
		if (scan->ir_scan || scan->end_state != TAP_IDLE || scan->num_fields != 1 ||
				scan->fields[0].num_bits != 41)
			return ERROR_NOT_IMPLEMENTED;
		uint8_t *entry = request + 4 + count * HPM_DR41_REQUEST_SIZE;
		if (scan->fields[0].out_value)
			memcpy(entry, scan->fields[0].out_value, HPM_DR41_CAPTURE_SIZE);
		entry[5] &= 1;
		captures[count++] = scan->fields[0].in_value;
		unsigned int idle = 0;
		while (cmd->next && cmd->next->type == JTAG_RUNTEST) {
			cmd = cmd->next;
			if (cmd->cmd.runtest->end_state != TAP_IDLE ||
					cmd->cmd.runtest->num_cycles > HPM_DR41_MAX_IDLE - idle)
				return ERROR_NOT_IMPLEMENTED;
			idle += cmd->cmd.runtest->num_cycles;
		}
		buf_set_u32(entry + HPM_DR41_CAPTURE_SIZE, 0, 16, idle);
	}
	if (count < 2)
		return ERROR_NOT_IMPLEMENTED;
	if (packed)
		return hpm_packed_dr41_queue(request + 4, captures, count);
	buf_set_u32(request + 2, 0, 16, count);
	unsigned int length = sizeof(response);
	if (hpm_prober_exchange(2, request, 4 + count * HPM_DR41_REQUEST_SIZE,
			response, &length) != ERROR_OK ||
			length != 2 + count * HPM_DR41_CAPTURE_SIZE) {
		raw_failed = true;
		return ERROR_JTAG_QUEUE_FAILED;
	}
	LOG_DEBUG("hpm_probex: compact DR41 packet, %u scans", count);
	for (unsigned int i = 0; i < count; ++i)
		if (captures[i])
			bit_copy(captures[i], 0, response + 2 + i * HPM_DR41_CAPTURE_SIZE, 0, 41);
	tap_set_end_state(TAP_IDLE);
	return ERROR_OK;
}

static int hpm_execute_queue(struct jtag_command *queue)
{
	if (raw_mode) {
		for (struct jtag_command *cmd = queue; cmd; cmd = cmd->next) {
			if (cmd->type == JTAG_RESET) {
				if (cmd->cmd.reset->trst > 0 || cmd->cmd.reset->srst > 0) {
					LOG_ERROR("hpm_probex: TRST/SRST pin control is unsupported");
					return ERROR_JTAG_QUEUE_FAILED;
				}
			}
		}
		if (raw_failed)
			return ERROR_JTAG_QUEUE_FAILED;
		int compact = hpm_try_dr41_queue(queue);
		if (compact != ERROR_NOT_IMPLEMENTED)
			return compact;
		if (raw_sequence_supported && sequence_queue_enabled)
			return hpm_sequence_queue(queue);
		for (struct jtag_command *cmd = queue; cmd;) {
			if (cmd->type == JTAG_RESET) {
				cmd = cmd->next;
				continue;
			}
			if (transport_type == 2 && cmd->type == JTAG_TLR_RESET) {
				if (hpm_raw_flush() != ERROR_OK || hpm_tap_reset() != ERROR_OK) {
					return ERROR_JTAG_QUEUE_FAILED;
				}
				/* The reset has already completed and OScan1 is online. */
				tap_set_state(TAP_IDLE);
				tap_set_end_state(TAP_IDLE);
				enum tap_state end_state = cmd->cmd.statemove->end_state;
				if (end_state == TAP_RESET || end_state == TAP_IDLE) {
					cmd = cmd->next;
					continue;
				}
			}
			struct jtag_command *last = cmd;
			while (last->next && last->next->type != JTAG_RESET &&
					!(transport_type == 2 && last->next->type == JTAG_TLR_RESET)) {
				last = last->next;
			}
			struct jtag_command *next = last->next;
			last->next = NULL;
			int result = bitbang_execute_queue(cmd);
			last->next = next;
			if (result != ERROR_OK || raw_failed) {
				return ERROR_JTAG_QUEUE_FAILED;
			}
			cmd = next;
		}
		return hpm_raw_flush() == ERROR_OK ? ERROR_OK : ERROR_JTAG_QUEUE_FAILED;
	}
	for (struct jtag_command *cmd = queue; cmd; cmd = cmd->next) {
		if (cmd->type == JTAG_TLR_RESET) {
			if (hpm_tap_reset() != ERROR_OK) {
				return ERROR_JTAG_QUEUE_FAILED;
			}
			continue;
		}
		if (cmd->type == JTAG_RESET && cmd->cmd.reset->trst <= 0 &&
				cmd->cmd.reset->srst <= 0) {
			continue;
		}
		if (cmd->type == JTAG_SLEEP) {
			alive_sleep((cmd->cmd.sleep->us + 999) / 1000);
			continue;
		}
		LOG_ERROR("hpm_probex: raw JTAG commands and TRST/SRST pin control are unsupported");
		return ERROR_JTAG_QUEUE_FAILED;
	}
	return ERROR_OK;
}
static int hpm_arm_access(uint8_t reg, bool ap, bool read, uint32_t *data)
{
	uint8_t req[13] = {0x02}, rep[10];
	buf_set_u32(req + 1, 0, 32, configured_hz);
	req[5] = (reg & 12) | (read ? 2 : 0) | (ap ? 1 : 0);
	if (!read)
		buf_set_u32(req + 9, 0, 32, *data);
	unsigned int n = sizeof(rep);
	int ret = hpm_prober_exchange(3, req, read ? 9 : sizeof(req), rep, &n);
	if (ret != ERROR_OK)
		return ret;
	if (n != (read ? 10 : 6) || rep[2] != 1)
		return ERROR_FAIL;
	if (read && data)
		*data = buf_get_u32(rep + 6, 0, 32);
	return ERROR_OK;
}

static int hpm_arm_select(uint32_t value)
{
	if (arm_select_valid && arm_select == value)
		return ERROR_OK;
	int ret = hpm_arm_access(DP_SELECT, false, false, &value);
	arm_select_valid = ret == ERROR_OK;
	if (arm_select_valid)
		arm_select = value;
	return ret;
}

static int hpm_arm_dp_select(const struct adiv5_dap *dap, unsigned int reg)
{
	if (is_adiv6(dap) || (reg & ~0xfcU) || ((reg & 0xf0) && (reg & 0xf) != DP_CTRL_STAT))
		return ERROR_NOT_IMPLEMENTED;
	if ((reg & 0xf) == DP_CTRL_STAT)
		return hpm_arm_select((arm_select & ~0xfU) | (reg >> 4));
	return ERROR_OK;
}

static int hpm_arm_dp_read(struct adiv5_dap *dap, unsigned int reg, uint32_t *data)
{
	int ret = hpm_arm_dp_select(dap, reg);
	return ret == ERROR_OK ? hpm_arm_access(reg, false, true, data) : ret;
}

static int hpm_arm_dp_write(struct adiv5_dap *dap, unsigned int reg, uint32_t data)
{
	int ret = hpm_arm_dp_select(dap, reg);
	if (ret != ERROR_OK)
		return ret;
	if (reg == DP_SELECT)
		return hpm_arm_select(data);
	return hpm_arm_access(reg, false, false, &data);
}

static int hpm_arm_ap_select(const struct adiv5_ap *ap, unsigned int reg)
{
	if (is_adiv6(ap->dap) || ap->ap_num > 255 || (reg & ~0xfcU))
		return ERROR_NOT_IMPLEMENTED;
	return hpm_arm_select(((uint32_t)ap->ap_num << 24) | (reg & 0xf0) | (arm_select & 0xf));
}

static int hpm_arm_ap_read(struct adiv5_ap *ap, unsigned int reg, uint32_t *data)
{
	int ret = hpm_arm_ap_select(ap, reg);
	if (ret == ERROR_OK)
		ret = hpm_arm_access(reg, true, true, data);
	if (ret == ERROR_OK && transport_is_dapdirect_swd())
		ret = hpm_arm_access(DP_RDBUFF, false, true, data);
	return ret;
}

static int hpm_arm_ap_write(struct adiv5_ap *ap, unsigned int reg, uint32_t data)
{
	int ret = hpm_arm_ap_select(ap, reg);
	if (ret == ERROR_OK)
		ret = hpm_arm_access(reg, true, false, &data);
	if (ret == ERROR_OK && transport_is_dapdirect_swd())
		ret = hpm_arm_access(DP_RDBUFF, false, true, NULL);
	return ret;
}

/* Firmware keeps CSW protection bits, handles TAR boundaries and checks
 * posted-write completion. An I/O failure can leave RAM partially written. */
static int hpm_arm_write_ram_words(struct adiv5_ap *ap, target_addr_t address,
		const uint8_t *data, size_t bytes)
{
	if (!transport_is_dapdirect_swd() || is_adiv6(ap->dap) || ap->ap_num > 255 ||
			configured_hz > 30000000 || !arm_bulk_ram_end ||
			address < arm_bulk_ram_start || address >= arm_bulk_ram_end ||
			bytes > arm_bulk_ram_end - address || max_payload < 16)
		return ERROR_NOT_IMPLEMENTED;

	/* The firmware handles SWD WAITs and checks sticky status itself. */
	uint32_t ctrl_stat = ap->dap->dp_ctrl_stat;
	int ret = hpm_arm_dp_write(ap->dap, DP_CTRL_STAT, ctrl_stat & ~CORUNDETECT);
	if (ret != ERROR_OK)
		return ERROR_FAIL;
	ret = hpm_arm_ap_write(ap, ADIV5_MEM_AP_REG_CSW,
			ap->csw_default | CSW_32BIT | CSW_ADDRINC_SINGLE);
	const size_t chunk_size = MIN(8168U, (max_payload - 12U) & ~3U);
	uint8_t req[HPM_MAX_PAYLOAD + 1U], reply[2];
	req[0] = 0x04;
	buf_set_u32(req + 1, 0, 32, configured_hz);
	req[11] = ap->ap_num;
	req[12] = 0;
	while (ret == ERROR_OK && bytes) {
		size_t count = MIN(bytes, chunk_size);
		buf_set_u32(req + 5, 0, 32, address);
		buf_set_u32(req + 9, 0, 16, count / 4);
		memcpy(req + 13, data, count);
		unsigned int n = sizeof(reply);
		ret = hpm_prober_exchange(3, req, count + 13, reply, &n);
		if (ret != ERROR_OK || n != sizeof(reply)) {
			ret = ERROR_FAIL;
			break;
		}
		address += count;
		data += count;
		bytes -= count;
	}
	// Firmware touched DP SELECT, CSW and TAR. Force fresh setup on the next access.
	dap_invalidate_cache(ap->dap);
	arm_select_valid = false;
	int restore = hpm_arm_dp_write(ap->dap, DP_CTRL_STAT, ctrl_stat);
	return ret == ERROR_OK && restore == ERROR_OK ? ERROR_OK : ERROR_FAIL;
}

static int hpm_arm_abort(struct adiv5_dap *dap, uint8_t *ack)
{
	int ret = hpm_arm_dp_write(dap, DP_ABORT, 1);
	if (ret == ERROR_OK && ack)
		*ack = transport_is_dapdirect_jtag() ? 2U : SWD_ACK_OK;
	return ret;
}

static int hpm_arm_attach(void)
{
	const bool jtag = transport_is_dapdirect_jtag();
	uint8_t req[9] = {jtag ? 0x06 : 0x01}, rep[10];
	unsigned int n = sizeof(rep);
	buf_set_u32(req + 1, 0, 32, configured_hz);
	req[5] = arm_bypass_ir;
	arm_select = 0;
	arm_select_valid = false;
	int ret = hpm_prober_exchange(3, req, jtag ? sizeof(req) : 5, rep, &n);
	if (ret != ERROR_OK)
		return ret;
	if (n != (jtag ? 6 : 10) || (!jtag && rep[2] != SWD_ACK_OK))
		return ERROR_FAIL;
	configured = true;
	return ERROR_OK;
}

static int hpm_arm_connect(struct adiv5_dap *dap)
{
	if (dap->multidrop_targetsel || is_adiv6(dap))
		return ERROR_NOT_IMPLEMENTED;
	dap_invalidate_cache(dap);
	int ret = hpm_arm_attach();
	if (ret == ERROR_OK)
		ret = dap_dp_init(dap);
	dap->do_reconnect = ret != ERROR_OK;
	return ret;
}

static int hpm_arm_sequence(struct adiv5_dap *dap, enum swd_special_seq seq)
{
	(void)dap;
	if (seq == LINE_RESET || (seq == JTAG_TO_SWD && transport_is_dapdirect_swd()) ||
			(seq == SWD_TO_JTAG && transport_is_dapdirect_jtag()))
		return hpm_arm_attach();
	return ERROR_NOT_IMPLEMENTED;
}

static int hpm_arm_sync(struct adiv5_dap *dap)
{
	(void)dap;
	return ERROR_OK; /* Register requests complete synchronously. */
}

static const struct dap_ops hpm_arm_dap_ops = {
	.connect = hpm_arm_connect,
	.send_sequence = hpm_arm_sequence,
	.queue_dp_read = hpm_arm_dp_read,
	.queue_dp_write = hpm_arm_dp_write,
	.queue_ap_read = hpm_arm_ap_read,
	.queue_ap_write = hpm_arm_ap_write,
	.write_ram_words = hpm_arm_write_ram_words,
	.queue_ap_abort = hpm_arm_abort,
	.run = hpm_arm_sync,
	.sync = hpm_arm_sync,
};

static int hpm_configure_transport(uint8_t type, uint32_t hz, uint32_t *actual)
{
	uint8_t req[] = { 0x21, type, 0, 0, 0, hz, hz >> 8, hz >> 16, hz >> 24 };
	uint8_t rep[14];
	unsigned int n = sizeof(rep);
	if (hpm_prober_exchange(0, req, sizeof(req), rep, &n) != ERROR_OK ||
			n != sizeof(rep) || rep[2] != type || rep[3] || rep[4] || rep[5])
		return ERROR_FAIL;
	*actual = buf_get_u32(rep + 10, 0, 32);
	return *actual ? ERROR_OK : ERROR_FAIL;
}

static int hpm_wch_switch_from_sdi(void)
{
	const uint32_t sdi_hz = 8000000;
	uint32_t actual;
	if (hpm_configure_transport(5, sdi_hz, &actual) != ERROR_OK || actual != sdi_hz)
		return ERROR_FAIL;

	const uint8_t cpbr[] = { 0x01, 0x7c };
	uint8_t rep[6];
	unsigned int n = sizeof(rep);
	if (hpm_prober_exchange(4, cpbr, sizeof(cpbr), rep, &n) != ERROR_OK || n != sizeof(rep))
		return ERROR_FAIL;
	if ((buf_get_u32(rep + 2, 0, 32) & 0xffff8401U) != 0x11538401U) {
		LOG_ERROR("hpm_probex: the SDI target did not report dual-wire support");
		return ERROR_FAIL;
	}

	/* Keep both writes in order and configure RVSWD before releasing this USB session. */
	const uint8_t shadow[] = { 0x02, 0x7e, 0x01, 0x04 };
	const uint8_t commit[] = { 0x02, 0x7d, 0x03, 0x84 };
	n = sizeof(rep);
	if (hpm_prober_exchange(4, shadow, sizeof(shadow), rep, &n) != ERROR_OK || n != 2)
		return ERROR_FAIL;
	n = sizeof(rep);
	if (hpm_prober_exchange(4, commit, sizeof(commit), rep, &n) != ERROR_OK || n != 2)
		return ERROR_FAIL;

	wch_switched_from_sdi = true;
	return ERROR_OK;
}

static int hpm_speed(int khz)
{
	if (khz <= 0 || khz > INT_MAX / 1000) {
		return ERROR_FAIL;
	}
	if (configured) {
		LOG_ERROR("hpm_probex: runtime speed changes are unsupported; restart OpenOCD");
		return ERROR_FAIL;
	}
	uint32_t hz = (uint32_t)khz * 1000;
	if (transport_is_dapdirect_swd() || transport_is_dapdirect_jtag()) {
		configured_hz = hz;
		actual_khz = khz;
		return ERROR_OK;
	}
	if (wch_from_sdi && hpm_wch_switch_from_sdi() != ERROR_OK)
		return ERROR_FAIL;

	uint32_t got;
	if (hpm_configure_transport(transport_type, hz, &got) != ERROR_OK) {
		if (wch_switched_from_sdi)
			LOG_ERROR("hpm_probex: RVSWD attach failed after switching the target from SDI");
		return ERROR_FAIL;
	}
	actual_khz = got / 1000;
	configured_hz = got;
	configured = true;
	LOG_INFO("hpm_probex: configured %s clock %u Hz", hpm_uses_wch() ? (transport_type == 5 ? "WCH SDI" : "WCH RVSWD") :
		transport_type == 1 ? "JTAG" : "cJTAG", got);
	return ERROR_OK;
}
static int hpm_khz(int khz, int *speed)
{
	if (khz <= 0 || khz > INT_MAX / 1000) {
		return ERROR_FAIL;
	}
	*speed = khz;
	return ERROR_OK;
}
static int hpm_speed_div(int speed, int *khz)
{
	(void)speed;
	*khz = actual_khz;
	return ERROR_OK;
}
static void hpm_log_sequence_clocks(const char *transport, const uint8_t *bitmap)
{
	static const unsigned int sub_mhz_khz[] = {100, 125, 200, 250, 300, 400,
		500, 600, 700, 750, 800, 900};
	char rates[8U * (HPM_SEQUENCE_CLOCK_MAX_MHZ + ARRAY_SIZE(sub_mhz_khz))] = "";
	size_t used = 0;
	for (unsigned int i = 0; i < ARRAY_SIZE(sub_mhz_khz) + HPM_SEQUENCE_CLOCK_MAX_MHZ; i++) {
		const bool sub_mhz = i < ARRAY_SIZE(sub_mhz_khz);
		const unsigned int bit = sub_mhz ? 101U + i : i - ARRAY_SIZE(sub_mhz_khz) + 1U;
		if (!buf_get_u32(bitmap, bit, 1))
			continue;
		const unsigned int khz = sub_mhz ? sub_mhz_khz[i] : 1000U * bit;
		int length = snprintf(rates + used, sizeof(rates) - used, "%s%u", used ? ", " : "", khz);
		if (length < 0 || (size_t)length >= sizeof(rates) - used)
			return;
		used += length;
	}
	if (used)
		LOG_INFO("hpm_probex: supported %s sequence clocks (kHz) %s", transport, rates);
	else
		LOG_INFO("hpm_probex: %s sequence clocks unavailable", transport);
}

static int hpm_check_transport(void)
{
	const uint8_t kind = transport_is_dapdirect_swd() ? 3 :
		transport_is_dapdirect_jtag() ? 4 : transport_type;
	const uint8_t request = 0x20;
	uint8_t reply[HPM_MAX_PAYLOAD + 2U];
	unsigned int length = sizeof(reply);
	if (hpm_prober_exchange(0, &request, 1, reply, &length) != ERROR_OK)
		return ERROR_FAIL;
	if (length < 6U || reply[3] || reply[4] || reply[5] ||
			length != 6U + reply[2] * HPM_TRANSPORT_RECORD_BYTES) {
		LOG_ERROR("hpm_probex: malformed debug transport list");
		return ERROR_FAIL;
	}
	bool available = false, sdi_available = false;
	for (unsigned int offset = 6U; offset < length; offset += HPM_TRANSPORT_RECORD_BYTES) {
		const uint8_t *entry = reply + offset;
		if (entry[0] == kind)
			available = entry[1] == 1;
		if (entry[0] == 5)
			sdi_available = entry[1] == 1;
	}
	if (!available || (wch_from_sdi && !sdi_available)) {
		LOG_ERROR("hpm_probex: firmware does not offer the requested debug transport (kind %u)", kind);
		return ERROR_FAIL;
	}
	return ERROR_OK;
}

static int hpm_init(void)
{
	bitbang_interface = raw_mode ? &hpm_raw_bitbang : NULL;
	raw_bits = 0;
	raw_samples_head = 0;
	raw_samples_count = 0;
	raw_pending_sample = false;
	raw_has_capture = false;
	sequence_head = 0;
	sequence_pending = 0;
	raw_failed = false;
	raw_packed_supported = false;
	raw_sequence_supported = false;
	dr41_batch_supported = false;
	raw_max_bits = HPM_RAW_LEGACY_BITS;
	sequence_max_clocks = HPM_RAW_LEGACY_BITS;
	static const uint16_t vids[] = { 0x34b7, 0x34b7, 0 };
	static const uint16_t pids[] = { 0x8003, 0xe001, 0 };
	failure = 0;
	wch_switched_from_sdi = false;
	configured = false;
	configured_hz = 0;
	memset(capabilities_known, 0, sizeof(capabilities_known));
	max_payload = HPM_MAX_PAYLOAD;
	max_response_payload = HPM_MAX_PAYLOAD;

	if (jtag_libusb_open(vids, pids, NULL, &device, NULL) != ERROR_OK) {
		LOG_ERROR("hpm_probex: cannot open probe");
		return ERROR_FAIL;
	}
	libusb_set_auto_detach_kernel_driver(device, 1);
	if (libusb_claim_interface(device, 0) != LIBUSB_SUCCESS) {
		LOG_ERROR("hpm_probex: cannot claim USB interface 0");
		goto fail;
	}
	int ps = libusb_get_max_packet_size(libusb_get_device(device), HPM_EP_OUT);
	if (ps <= 0) {
		LOG_ERROR("hpm_probex: cannot determine endpoint packet size");
		goto release;
	}
	packet_size = ps;
	/* Discard replies left by a previous host before establishing the session. */
	uint8_t discard[HPM_USB_READ_BYTES];
	int transferred;
	while (libusb_bulk_transfer(device, HPM_EP_IN, discard, sizeof(discard),
			&transferred, 10) == 0 && transferred > 0) {
		;
	}
	next_request_tag = 0;
	reply_head = reply_count = 0;
	uint8_t hello[] = { 1, 2, 2, 0, 0xf4, 0x1f };
	uint8_t rep[32];
	unsigned int n = sizeof(rep);
	if (hpm_prober_exchange(0, hello, sizeof(hello), rep, &n) != ERROR_OK || n != 15 || rep[2] != 2 || rep[4] != 0 ||
			(rep[5] | (rep[6] << 8)) < 64) {
		LOG_ERROR("hpm_probex: incompatible protocol or payload limit");
		goto release;
	}
	const unsigned int hello_limit = MIN(HPM_MAX_PAYLOAD, buf_get_u32(rep + 5, 0, 16));
	const uint8_t get_limits = 0x05;
	n = sizeof(rep);
	if (hpm_prober_exchange(0, &get_limits, 1, rep, &n) != ERROR_OK || n != 8) {
		LOG_ERROR("hpm_probex: could not read V2 payload limits");
		goto release;
	}
	const unsigned int request_limit = buf_get_u32(rep + 2, 0, 16);
	const unsigned int response_limit = buf_get_u32(rep + 4, 0, 16);
	max_response_payload = MIN(hello_limit, response_limit);
	max_payload = MIN(max_response_payload, request_limit);
	if (max_payload < 64 || !rep[6]) {
		LOG_ERROR("hpm_probex: unusable V2 payload or response window");
		goto release;
	}
	if (hpm_check_transport() != ERROR_OK)
		goto release;
	if (raw_mode && hpm_uses_wch()) {
		LOG_ERROR("hpm_probex: WCH transports require direct DMI mode");
		goto release;
	}
	if (raw_mode) {
		uint8_t req = 1, info[HPM_JTAG_INFO_BYTES + 2U * HPM_SEQUENCE_CLOCK_BITMAP_BYTES];
		bool raw_cjtag_supported = false;
		n = sizeof(info);
		if (hpm_prober_exchange(2, &req, 1, info, &n) == ERROR_OK &&
				n == sizeof(info) && info[2] == 1) {
			unsigned int max_cycles = buf_get_u32(info + 4, 0, 16);
			uint32_t features = buf_get_u32(info + 6, 0, 32);
			raw_cjtag_supported = features & (1U << 3);
			if (max_cycles) {
				raw_max_bits = MIN(max_cycles, HPM_RAW_BITS);
				sequence_max_clocks = MIN(max_cycles, HPM_SEQUENCE_CLOCKS);
				packed_max_clocks = MIN(max_cycles, HPM_PACKED_DR41_CLOCKS);
			}
			raw_packed_supported = features & HPM_JTAG_CAP_PACKED_TMS_TDI;
			raw_sequence_supported = features & (1U << 2);
			/* Earlier experimental firmware advertised DR41 for only some clocks. */
			dr41_batch_supported = info[3] >= HPM_JTAG_DR41_ALL_CLOCKS_MINOR &&
				(features & HPM_JTAG_CAP_DR41_BATCH) != 0;
			if (features & HPM_JTAG_CAP_SEQUENCE_FREQUENCIES) {
				hpm_log_sequence_clocks("JTAG", info + HPM_JTAG_INFO_BYTES);
				hpm_log_sequence_clocks("cJTAG TCKC",
						info + HPM_JTAG_INFO_BYTES + HPM_SEQUENCE_CLOCK_BITMAP_BYTES);
			}
		}
		if (transport_type == 2 && !raw_cjtag_supported) {
			LOG_ERROR("hpm_probex: firmware does not support raw cJTAG cycles");
			goto release;
		}
		if (failure || (!raw_sequence_supported && !raw_packed_supported)) {
			LOG_ERROR("hpm_probex: firmware does not advertise raw scans");
			goto release;
		}
		LOG_INFO("hpm_probex: raw JTAG %s", raw_sequence_supported ?
			"sequences" : "packed cycles");
		if (raw_sequence_supported && sequence_queue_enabled) {
			LOG_INFO("hpm_probex: native sequence queue enabled");
			if (usb_pipeline_enabled)
				LOG_INFO("hpm_probex: raw sequence USB pipeline enabled (depth %u)",
						HPM_SEQUENCE_PIPELINE_DEPTH);
		}
	}
	return ERROR_OK;
release:
	libusb_release_interface(device, 0);
fail:
	jtag_libusb_close(device);
	device = NULL;
	return ERROR_FAIL;
}
static int hpm_quit(void)
{
	int result = ERROR_OK;
	if (device) {
		if (!failure) {
			if (wch_switched_from_sdi && configured) {
				uint32_t shadow = 0x5aa58401, commit = 0x5aa58403;
				if (hpm_dmi(true, 0x7e, &shadow) == ERROR_OK && hpm_dmi(true, 0x7d, &commit) == ERROR_OK) {
					LOG_INFO("hpm_probex: switched the target back to WCH SDI");
				} else {
					LOG_ERROR("hpm_probex: could not switch the target back to WCH SDI");
					result = ERROR_FAIL;
				}
			}
			uint8_t req[] = { 0x23 }, rep[16];
			unsigned int n = sizeof(rep);
			hpm_prober_exchange(0, req, sizeof(req), rep, &n);
		}
		libusb_release_interface(device, 0);
		jtag_libusb_close(device);
		device = NULL;
	}
	memset(capabilities_known, 0, sizeof(capabilities_known));
	return result;
}
/* The adapter's DMI bridge is required for operation; these switches control
 * only the optional probe-side memory offloads. */
COMMAND_HANDLER(hpm_feature_command)
{
	if (CMD_ARGC > 2) {
		return ERROR_COMMAND_SYNTAX_ERROR;
	}
	int first = 0, last = HPM_PROBER_FEATURE_COUNT;
	if (CMD_ARGC > 0) {
		for (first = 0; first < HPM_PROBER_FEATURE_COUNT; first++) {
			if (!strcmp(CMD_ARGV[0], feature_names[first])) {
				break;
			}
		}
		if (first == HPM_PROBER_FEATURE_COUNT) {
			return ERROR_COMMAND_SYNTAX_ERROR;
		}
		last = first + 1;
	}
	if (CMD_ARGC == 2) {
		COMMAND_PARSE_ON_OFF(CMD_ARGV[1], feature_enabled[first]);
	}

	for (int i = first; i < last; i++) {
		unsigned int word = i == HPM_PROBER_FEATURE_ABSTRACT ? 1 : 0;
		unsigned int bit = i == HPM_PROBER_FEATURE_SBA ? 30 :
			(i == HPM_PROBER_FEATURE_PROGBUF ? 19 : 8);
		const char *firmware = !capabilities_known[word] ? "unknown" :
			(firmware_capabilities[word] & (1UL << bit)) ? "supported" : "unsupported";
		command_print(CMD, "%s: %s (firmware: %s)", feature_names[i],
			feature_enabled[i] ? "on" : "off", firmware);
	}
	return ERROR_OK;
}

COMMAND_HANDLER(hpm_arm_bypass_ir_command)
{
	if (CMD_ARGC != 1)
		return ERROR_COMMAND_SYNTAX_ERROR;
	unsigned int bits;
	COMMAND_PARSE_NUMBER(uint, CMD_ARGV[0], bits);
	if (bits > 28)
		return ERROR_COMMAND_ARGUMENT_INVALID;
	arm_bypass_ir = bits;
	return ERROR_OK;
}

COMMAND_HANDLER(hpm_transport_command)
{
	if (adapter_driver != &hpm_prober_adapter_driver)
		return ERROR_NOT_IMPLEMENTED;
	if (CMD_ARGC != 1) {
		return ERROR_COMMAND_SYNTAX_ERROR;
	}
	if (!strcmp(CMD_ARGV[0], "jtag")) {
		transport_type = 1;
	} else if (!strcmp(CMD_ARGV[0], "cjtag")) {
		transport_type = 2;
	} else if (!strcmp(CMD_ARGV[0], "wch-sdi")) {
		transport_type = 5;
	} else if (!strcmp(CMD_ARGV[0], "wch-rvswd") ||
			!strcmp(CMD_ARGV[0], "wch-rvswd-from-sdi")) {
		transport_type = 6;
	} else {
		return ERROR_COMMAND_SYNTAX_ERROR;
	}
	wch_from_sdi = !strcmp(CMD_ARGV[0], "wch-rvswd-from-sdi");
	return ERROR_OK;
}
COMMAND_HANDLER(hpm_mode_command)
{
	if (adapter_driver != &hpm_prober_adapter_driver)
		return ERROR_NOT_IMPLEMENTED;
	if (CMD_ARGC != 1) {
		return ERROR_COMMAND_SYNTAX_ERROR;
	}
	if (!strcmp(CMD_ARGV[0], "raw")) {
		raw_mode = true;
	} else if (!strcmp(CMD_ARGV[0], "direct")) {
		raw_mode = false;
	} else {
		return ERROR_COMMAND_SYNTAX_ERROR;
	}
	hpm_prober_adapter_driver.riscv_debug_ops = raw_mode ? NULL : &hpm_riscv_debug_ops;
	hpm_prober_adapter_driver.capabilities = raw_mode ?
		&hpm_raw_capabilities : &hpm_capabilities;
	hpm_prober_adapter_driver.jtag_ops->read_idcode = raw_mode ? NULL : hpm_read_idcode;
	return ERROR_OK;
}
COMMAND_HANDLER(hpm_dmi_batch_command)
{
	if (CMD_ARGC != 1) {
		return ERROR_COMMAND_SYNTAX_ERROR;
	}
	COMMAND_PARSE_ON_OFF(CMD_ARGV[0], dmi_batch_enabled);
	dmi_batch_configured = true;
	return ERROR_OK;
}
COMMAND_HANDLER(hpm_sequence_queue_command)
{
	if (CMD_ARGC > 1)
		return ERROR_COMMAND_SYNTAX_ERROR;
	if (CMD_ARGC == 1)
		COMMAND_PARSE_ON_OFF(CMD_ARGV[0], sequence_queue_enabled);
	command_print(CMD, "sequence_queue: %s", sequence_queue_enabled ? "on" : "off");
	return ERROR_OK;
}
COMMAND_HANDLER(hpm_usb_pipeline_command)
{
	if (CMD_ARGC > 1)
		return ERROR_COMMAND_SYNTAX_ERROR;
	if (CMD_ARGC == 1)
		COMMAND_PARSE_ON_OFF(CMD_ARGV[0], usb_pipeline_enabled);
	command_print(CMD, "usb_pipeline: %s", usb_pipeline_enabled ? "on" : "off");
	return ERROR_OK;
}

COMMAND_HANDLER(hpm_dr41_batch_command)
{
	if (CMD_ARGC != 1)
		return ERROR_COMMAND_SYNTAX_ERROR;
	COMMAND_PARSE_ON_OFF(CMD_ARGV[0], dr41_batch_enabled);
	return ERROR_OK;
}

COMMAND_HANDLER(hpm_arm_bulk_ram_command)
{
	if (CMD_ARGC != 2)
		return ERROR_COMMAND_SYNTAX_ERROR;
	uint64_t start, bytes;
	COMMAND_PARSE_NUMBER(u64, CMD_ARGV[0], start);
	COMMAND_PARSE_NUMBER(u64, CMD_ARGV[1], bytes);
	if ((start | bytes) & 3 || start > UINT32_MAX || !bytes ||
			bytes > (UINT64_C(1) << 32) - start)
		return ERROR_COMMAND_ARGUMENT_INVALID;
	arm_bulk_ram_start = start;
	arm_bulk_ram_end = start + bytes;
	return ERROR_OK;
}

static const struct command_registration hpm_subcommands[] = {
	{ .name = "usb_pipeline", .handler = hpm_usb_pipeline_command, .mode = COMMAND_CONFIG,
	  .help = "Allow two pending USB requests in the native raw JTAG sequence queue (default: off)",
	  .usage = "[on|off]" },
	{ .name = "arm_bulk_ram", .handler = hpm_arm_bulk_ram_command, .mode = COMMAND_CONFIG,
	  .help = "Enable native SWD writes in an explicitly configured RAM range.", .usage = "start bytes" },
	{ .name = "dr41_batch", .handler = hpm_dr41_batch_command, .mode = COMMAND_CONFIG,
	  .help = "Batch matching raw JTAG or cJTAG DR41 scans when supported", .usage = "on|off" },
	{ .name = "sequence_queue", .handler = hpm_sequence_queue_command, .mode = COMMAND_ANY,
	  .help = "Use native JTAG queue encoding when sequence packets are supported", .usage = "[on|off]" },
	{ .name = "feature", .handler = hpm_feature_command, .mode = COMMAND_ANY,
	  .help = "Query or enable probe-side memory offloads", .usage = "[sba|progbuf|abstract [on|off]]" },
	{ .name = "transport", .handler = hpm_transport_command, .mode = COMMAND_CONFIG,
	  .help = "Select JTAG, cJTAG, or a WCH direct transport",
	  .usage = "jtag|cjtag|wch-sdi|wch-rvswd|wch-rvswd-from-sdi" },
	{ .name = "mode", .handler = hpm_mode_command, .mode = COMMAND_CONFIG,
	  .help = "Force raw JTAG scans or use direct probe operations", .usage = "raw|direct" },
	{ .name = "arm_bypass_ir", .handler = hpm_arm_bypass_ir_command, .mode = COMMAND_CONFIG,
	  .help = "IR width of the single TAP after the Arm ADIv5 TAP", .usage = "0..28" },
	{ .name = "dmi_batch", .handler = hpm_dmi_batch_command, .mode = COMMAND_ANY,
	  .help = "Enable queued raw JTAG DMI reads when supported by the DM", .usage = "on|off" },
	COMMAND_REGISTRATION_DONE
};
static const struct command_registration hpm_commands[] = {
	{ .name = "hpm_probex", .mode = COMMAND_ANY, .chain = hpm_subcommands,
	  .help = "HPM Probe X configuration", .usage = "" },
	COMMAND_REGISTRATION_DONE
};
static struct jtag_interface hpm_jtag = { .execute_queue = hpm_execute_queue, .read_idcode = hpm_read_idcode };
struct adapter_driver hpm_prober_adapter_driver = {
	.name = "hpm_probex",
	.transport_ids = TRANSPORT_JTAG,
	.transport_preferred_id = TRANSPORT_JTAG, .commands = hpm_commands,
	.init = hpm_init, .quit = hpm_quit, .speed = hpm_speed,
	.khz = hpm_khz, .speed_div = hpm_speed_div, .jtag_ops = &hpm_jtag,
	.capabilities = &hpm_capabilities, .riscv_debug_ops = &hpm_riscv_debug_ops,
};

/* OpenOCD allows one JTAG transport per adapter declaration. Keep the raw
 * RISC-V/JTAG adapter selectable under its existing name. */
struct adapter_driver hpm_prober_arm_adapter_driver = {
	.name = "hpm_probex_dap",
	.transport_ids = TRANSPORT_DAPDIRECT_SWD | TRANSPORT_DAPDIRECT_JTAG,
	.transport_preferred_id = TRANSPORT_DAPDIRECT_SWD, .commands = hpm_commands,
	.init = hpm_init, .quit = hpm_quit, .speed = hpm_speed,
	.khz = hpm_khz, .speed_div = hpm_speed_div,
	.dap_jtag_ops = &hpm_arm_dap_ops, .dap_swd_ops = &hpm_arm_dap_ops,
};
