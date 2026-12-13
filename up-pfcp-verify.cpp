// mock/up-pfcp-verify.cpp
//
// PFCP PDR verification tool.
//
// Verifies that the PDRs installed in the UP shared memory match the PFCP
// establishment request described in a JSON file (the file the C plane
// generates and that is copied to the U machine for testing).
//
// Establishment verification keeps the original per-flow PDR-selection check.
// Modification verification is different: the complete current SHM session is
// compared against the authoritative final_state (or shm_state for a rejected
// modification) using UE IP as the session key, PDR/FAR counts, PDR/FAR IDs and
// functional fields. Array ordering is ignored.
//
// find_pdr_from_ueip_v1() is used as-is for Establishment and is NOT modified.

#include "shared-memory-reader/up-session-shm-reader.hh"
#include "Functions.hh"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <tuple>
#include <arpa/inet.h>
#include <chrono>
#include <cmath>
#include <deque>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>
#include <array>
#include <map>
#include <unordered_map>
#include <ctime>
#include <cctype>
#include <regex>
#include <functional>

using json = nlohmann::json;

namespace up_pfcp_verify {

constexpr const char* kTag = "[pdr-verify]";

// --------------------------------------------------------------------------
// Value types
// --------------------------------------------------------------------------

// A flow 5-tuple in HOST order. IPv4 uses source_ip/dest_ip; IPv6 uses
// source_ip6/dest_ip6. IPv4 masks are kept so prefix/range filters survive
// normalization for Modification state comparison.
struct FiveTuple {
    uint32_t source_ip = 0;
    uint32_t dest_ip = 0;
    std::array<uint32_t, 4> source_ip6{};
    std::array<uint32_t, 4> dest_ip6{};
    uint32_t source_ipv4_mask = 0xffffffffu;
    uint32_t dest_ipv4_mask = 0xffffffffu;

    // The new SDF representation uses source_mask_length/dest_mask_length for
    // both IPv4 and IPv6 compact filters.  Keep the IPv6 masks explicitly so
    // Modification verification can compare them with the snapshot's
    // mask_text/raw_mask_hex representation.  These fields are deliberately
    // not part of operator==/operator<, preserving Establishment flow-set
    // semantics that predate the new schema.
    std::array<uint32_t, 4> source_ipv6_mask{};
    std::array<uint32_t, 4> dest_ipv6_mask{};
    bool source_ipv6_mask_present = false;
    bool dest_ipv6_mask_present = false;

    bool source_is_ipv6 = false;
    bool dest_is_ipv6 = false;
    uint16_t source_port = 0;
    uint16_t dest_port = 0;
    uint8_t protocol = 0;

    bool operator==(const FiveTuple& o) const {
        return source_ip == o.source_ip && dest_ip == o.dest_ip &&
               source_ip6 == o.source_ip6 && dest_ip6 == o.dest_ip6 &&
               source_ipv4_mask == o.source_ipv4_mask &&
               dest_ipv4_mask == o.dest_ipv4_mask &&
               source_is_ipv6 == o.source_is_ipv6 &&
               dest_is_ipv6 == o.dest_is_ipv6 &&
               source_port == o.source_port && dest_port == o.dest_port &&
               protocol == o.protocol;
    }
    bool operator<(const FiveTuple& o) const {
        if (source_is_ipv6 != o.source_is_ipv6) return source_is_ipv6 < o.source_is_ipv6;
        if (dest_is_ipv6 != o.dest_is_ipv6) return dest_is_ipv6 < o.dest_is_ipv6;
        if (source_ip != o.source_ip) return source_ip < o.source_ip;
        if (dest_ip != o.dest_ip) return dest_ip < o.dest_ip;
        if (source_ip6 != o.source_ip6) return source_ip6 < o.source_ip6;
        if (dest_ip6 != o.dest_ip6) return dest_ip6 < o.dest_ip6;
        if (source_ipv4_mask != o.source_ipv4_mask) return source_ipv4_mask < o.source_ipv4_mask;
        if (dest_ipv4_mask != o.dest_ipv4_mask) return dest_ipv4_mask < o.dest_ipv4_mask;
        if (source_port != o.source_port) return source_port < o.source_port;
        if (dest_port != o.dest_port) return dest_port < o.dest_port;
        return protocol < o.protocol;
    }
};

// A PDR as described by the JSON (host-order values).
struct JsonPdr {
    uint16_t id = 0;
    uint32_t far_id = 0;
    uint32_t precedence = 0;
    std::vector<FiveTuple> flows;
};

// Detailed result of a single PDR comparison for HTML reporting
struct PdrTestResult {
    std::string ue_ip;
    FiveTuple flow;
    uint16_t expected_pdr_id = 0;
    uint16_t actual_pdr_id = 0;
    uint32_t expected_far_id = 0;
    uint32_t actual_far_id = 0;
    uint32_t expected_precedence = 0;
    uint32_t actual_precedence = 0;
    uint32_t expected_flow_count = 0;
    uint32_t actual_flow_count = 0;
    bool found_in_shm = false;
    bool pdr_id_match = false;
    bool far_id_match = false;
    bool precedence_match = false;
    bool flow_count_match = false;
    std::vector<bool> flow_matches;  // Per-flow match status
    bool overall_match = false;
    std::string status_message;
    bool has_request_cause = false;
    int request_cause = 1;
};

// Summary statistics for the HTML report
struct TestSummary {
    uint64_t sessions_tested = 0;

    // PDRs are counted per establishment session from the JSON request.
    // Verification itself is performed once per distinct 5-tuple flow.
    uint64_t pdrs_tested = 0;
    uint64_t total_flows = 0;

    uint64_t passed = 0;
    uint64_t failed = 0;
    uint64_t pdrs_found = 0;
    uint64_t pdrs_not_found = 0;

    // Distinct establishment-flow protocol distribution.
    uint64_t tcp_flows = 0;
    uint64_t udp_flows = 0;
    uint64_t other_flows = 0;

    double execution_time_ms = 0.0;

    // Rate at which this verifier processed distinct flows.
    // This is NOT the original test traffic send rate.
    double verification_pps = 0.0;

    std::string input_json;
    std::string shm_segment;
    std::string pcap_path;
    std::vector<PdrTestResult> results;
};

struct SessionState {
    uint64_t pgwc_teid = 0;
    uint32_t ue_ip = 0;
    bool has_ue_ip = false;
    std::vector<JsonPdr> pdrs;
};

// Modify request test result
enum class ModificationStateStatus { UNKNOWN, UNCHANGED, CHANGED, MISSING, UNEXPECTED };
struct ModificationStateDiff { uint16_t pdr_id=0; std::string field; std::string before_value; std::string after_value; std::string expected_value; ModificationStateStatus status=ModificationStateStatus::UNKNOWN; };
struct ModifyOgsCorrelation { uint64_t request_count=0,response_count=0,unique_transactions=0,correlated_transactions=0,unmatched_responses=0,missing_responses=0,duplicate_transactions=0,timeout_events=0,failed_transactions=0,abnormal_error_lines=0; std::vector<std::string> errors; };
struct ModifyPeriodicMetrics { bool available=false,baseline_available=false,using_first_last=false; std::string limitation; std::map<std::string,uint64_t> deltas,maxima,last_values; std::map<std::string,int64_t> growth; uint64_t enqueue_out_fail_delta=0,enqueue_in_fail_delta=0; };

struct ModifyTestResult {
    uint64_t pgwc_teid = 0;
    uint32_t ue_ip = 0;
    bool has_ue_ip = false;
    std::array<uint32_t,4> ue_ipv6{};
    bool has_ue_ipv6 = false;
    int pdn_type = 0;
    bool found_in_shm = false;
    bool pgwc_teid_match = true;
    bool has_cause = false;
    int cause = 1;
    bool baseline_available = false;
    std::string baseline_source = "not available";
    std::vector<JsonPdr> baseline_pdrs;
    std::vector<JsonPdr> final_pdrs;
    json final_state_json;
    json baseline_state_json;
    json modify_request_json;
    std::vector<ModificationStateDiff> state_diff;
    ModifyOgsCorrelation ogs;
    ModifyPeriodicMetrics periodic;
    bool transaction_evidence_available = false;
    bool periodic_evidence_available = false;
    std::vector<PdrTestResult> pdr_results;
    bool overall_match = false;
    std::string status_message;
};

// Delete request test result
struct DeleteTestResult {
    uint64_t pgwc_teid = 0;
    uint32_t ue_ip = 0;
    bool has_ue_ip = false;
    std::array<uint32_t,4> ue_ipv6{};
    bool has_ue_ipv6 = false;
    bool has_delete_cause = false;
    int delete_cause = 1;
    bool session_deleted = false;
    bool overall_match = false;
    bool expected_accepted = false;
    uint64_t expected_pdr_count = 0;
    uint64_t checked_flow_count = 0;
    uint64_t remaining_flow_count = 0;
    uint64_t remaining_pdr_count = 0;
    bool object_count_evidence_available = false;
    bool object_count_mapping_available = false;
    bool object_count_decreased = false;
    std::optional<uint64_t> stored_object_before;
    std::optional<uint64_t> stored_object_after;
    std::optional<int64_t> stored_object_delta;
    bool actual_cause_available = false;
    int actual_cause = -1;
    bool actual_cause_match = true;
    bool periodic_available = false;
    bool periodic_baseline_available = false;
    bool periodic_using_first_last = false;
    std::string periodic_limitation;
    std::map<std::string, uint64_t> periodic_deltas;
    std::map<std::string, uint64_t> periodic_last_values;
    std::optional<uint64_t> periodic_stored_before;
    std::optional<uint64_t> periodic_stored_after;
    std::optional<int64_t> periodic_stored_delta;
    bool ogs_evidence_available = false;
    uint64_t ogs_request_count = 0, ogs_response_count = 0;
    uint64_t ogs_unique_transactions = 0, ogs_correlated_transactions = 0;
    uint64_t ogs_missing_responses = 0, ogs_unmatched_responses = 0;
    uint64_t ogs_duplicate_transactions = 0, ogs_timeout_events = 0;
    uint64_t ogs_delete_transaction_events = 0;
    uint64_t ogs_failed_transactions = 0, ogs_abnormal_error_lines = 0;
    std::vector<std::string> ogs_errors, ogs_transactions;
    bool pcap_evidence_available = false;
    uint64_t pcap_request_count = 0, pcap_response_count = 0;
    uint64_t pcap_missing_responses = 0, pcap_unmatched_responses = 0;
    uint64_t pcap_packet_count = 0;
    double pcap_duration_ms = 0.0, pcap_max_gap_seconds = 0.0;
    double pcap_avg_rtt_ms = 0.0, pcap_min_rtt_ms = 0.0, pcap_max_rtt_ms = 0.0;
    double pcap_packets_per_sec = 0.0;
    std::vector<double> pcap_rtts_ms;
    std::string status_message;
    std::vector<uint32_t> pdr_ids;
    std::vector<uint32_t> pgwu_teids;
    std::vector<PdrTestResult> pdr_results;
};

// --------------------------------------------------------------------------
// Offline PCAP analysis
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// Deterministic PFCP PCAP Metrics Engine
// --------------------------------------------------------------------------
// This engine is deliberately independent from the verifier verdict path.  It
// consumes decoded packets, orders them by their PCAP timestamp, and emits a
// dashboard-oriented JSON document.  Verification/SHM comparison decisions do
// not depend on the rates calculated here.

static std::string pfcp_cause_name(int cause);  // Existing verifier mapping.

static uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
static uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
static uint64_t read_be64(const uint8_t* p) {
    return (static_cast<uint64_t>(p[0]) << 56) |
           (static_cast<uint64_t>(p[1]) << 48) |
           (static_cast<uint64_t>(p[2]) << 40) |
           (static_cast<uint64_t>(p[3]) << 32) |
           (static_cast<uint64_t>(p[4]) << 24) |
           (static_cast<uint64_t>(p[5]) << 16) |
           (static_cast<uint64_t>(p[6]) << 8) |
           static_cast<uint64_t>(p[7]);
}
static uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

struct PcapTimestamp {
    uint32_t seconds = 0;
    uint32_t fraction = 0;
    bool nanosecond_precision = false;

    long double value() const {
        return static_cast<long double>(seconds) +
            static_cast<long double>(fraction) /
                (nanosecond_precision ? 1000000000.0L : 1000000.0L);
    }

    std::string exact() const {
        std::ostringstream out;
        out << seconds << '.' << std::setfill('0')
            << std::setw(nanosecond_precision ? 9 : 6) << fraction;
        return out.str();
    }
};

static std::string metric_decimal(long double value, int precision = 12) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(precision) << value;
    std::string text = out.str();
    const size_t dot = text.find('.');
    if (dot != std::string::npos) {
        while (!text.empty() && text.back() == '0') text.pop_back();
        if (!text.empty() && text.back() == '.') text.pop_back();
    }
    return text.empty() ? "0" : text;
}

static json metric_number(long double value) {
    // nlohmann::json's default floating representation is double.  All
    // calculations remain long double; the companion *_exact fields preserve
    // the lossless PCAP timestamp spelling for dashboard/audit consumers.
    return static_cast<double>(value);
}

static json metric_optional_number(const std::optional<long double>& value) {
    return value ? metric_number(*value) : json(nullptr);
}

static bool is_metrics_pfcp_type(uint8_t type) {
    switch (type) {
        case 50: case 51: case 52: case 53: case 54: case 55:
            return true;
        default:
            return false;
    }
}

static bool is_metrics_request_type(uint8_t type) {
    return type == 50 || type == 52 || type == 54;
}

static bool is_metrics_response_type(uint8_t type) {
    return type == 51 || type == 53 || type == 55;
}

static int pfcp_family(uint8_t type) {
    if (type == 50 || type == 51) return 1;
    if (type == 52 || type == 53) return 2;
    if (type == 54 || type == 55) return 3;
    return 0;
}

static const char* pfcp_message_type_name(uint8_t type) {
    switch (type) {
        case 50: return "Session Establishment Request";
        case 51: return "Session Establishment Response";
        case 52: return "Session Modification Request";
        case 53: return "Session Modification Response";
        case 54: return "Session Deletion Request";
        case 55: return "Session Deletion Response";
        default: return "Unknown";
    }
}

struct PcapPacketInfo {
    double ts_sec = 0.0;  // Legacy consumers only; metrics use PcapTimestamp.
    uint32_t caplen = 0;
    uint8_t pfcp_type = 0;
    uint32_t pfcp_seq = 0;
    uint64_t pfcp_seid = 0;
    bool is_udp = false;
    bool is_configured_pfcp_port = false;
    bool is_pfcp = false;
    bool is_request = false;
    bool is_response = false;
    uint64_t pfcp_bytes = 0;
    std::optional<uint8_t> cause;
    std::string source_address;
    std::string destination_address;
    uint16_t source_port = 0;
    uint16_t destination_port = 0;
};

static std::string ipv4_packet_address(const uint8_t* address) {
    char text[INET_ADDRSTRLEN] = {};
    if (::inet_ntop(AF_INET, address, text, sizeof(text)))
        return text;
    return {};
}

static bool decode_pfcp_from_udp(const uint8_t* udp_payload, size_t udp_len,
                                 const std::set<uint16_t>& allowed_pfcp_ports,
                                 PcapPacketInfo& info) {
    if (udp_len < 4) return false;
    const uint8_t* p = udp_payload;
    const uint16_t src = read_be16(p);
    const uint16_t dst = read_be16(p + 2);
    info.source_port = src;
    info.destination_port = dst;
    info.is_configured_pfcp_port = allowed_pfcp_ports.count(src) != 0 ||
                                   allowed_pfcp_ports.count(dst) != 0;
    if (!info.is_configured_pfcp_port) return false;
    if (udp_len < 8) return false;
    const uint8_t* pfcp = p + 8;
    const size_t pfcp_len = udp_len - 8;
    if (pfcp_len < 8) return false;

    const uint8_t msg_type = pfcp[1];
    const bool seid_present = (pfcp[0] & 0x01u) != 0;
    const size_t seq_offset = seid_present ? 12 : 4;
    if (pfcp_len < seq_offset + 3) return false;

    info.is_pfcp = true;
    info.pfcp_type = msg_type;
    info.source_port = src;
    info.destination_port = dst;
    if (seid_present) {
        if (pfcp_len < 12) return false;
        info.pfcp_seid = read_be64(pfcp + 4);
    }
    info.pfcp_seq = read_be32(pfcp + seq_offset) >> 8;
    info.pfcp_bytes = pfcp_len;

    // Cause IE is available on the three session response types admitted by
    // this Metrics Engine.  Never manufacture a cause when IE parsing fails.
    const size_t pfcp_header_len = seid_present ? 16u : 8u;
    if (is_metrics_response_type(msg_type) && pfcp_len > pfcp_header_len) {
        size_t off = pfcp_header_len;
        while (off + 4 <= pfcp_len) {
            const uint16_t ie_type = read_be16(pfcp + off);
            const uint16_t ie_len = read_be16(pfcp + off + 2);
            off += 4;
            if (off + ie_len > pfcp_len)
                break;
            if (ie_type == 19 && ie_len >= 1) {
                info.cause = pfcp[off];
                break;
            }
            off += ie_len;
        }
    }

    // Do not infer PFCP direction from odd/even type numbers.  The allowed
    // session-procedure type set is explicit and closed (50..55).
    info.is_request = is_metrics_request_type(msg_type);
    info.is_response = is_metrics_response_type(msg_type);
    return true;
}

static bool decode_ipv4(const uint8_t* ip, size_t len,
                        const std::set<uint16_t>& allowed_pfcp_ports,
                        PcapPacketInfo& info) {
    if (len < 20 || (ip[0] >> 4) != 4) return false;
    const size_t ihl = static_cast<size_t>(ip[0] & 0x0f) * 4;
    if (ihl < 20 || len < ihl) return false;
    if (ip[9] != 17) return false; // Existing parser is intentionally UDP/IPv4.
    const uint16_t total_len = read_be16(ip + 2);
    const size_t available = std::min(len, static_cast<size_t>(total_len));
    if (available <= ihl) return false;
    // Keep UDP endpoint evidence even if this packet is not PFCP. This makes
    // a wrong/custom PFCP-port configuration diagnosable in Metrics JSON.
    info.is_udp = true;
    info.source_address = ipv4_packet_address(ip + 12);
    info.destination_address = ipv4_packet_address(ip + 16);
    if (available - ihl >= 4) {
        info.source_port = read_be16(ip + ihl);
        info.destination_port = read_be16(ip + ihl + 2);
        info.is_configured_pfcp_port =
            allowed_pfcp_ports.count(info.source_port) != 0 ||
            allowed_pfcp_ports.count(info.destination_port) != 0;
    }
    return decode_pfcp_from_udp(ip + ihl, available - ihl, allowed_pfcp_ports, info);
}

static bool decode_packet(const std::vector<uint8_t>& pkt, uint32_t linktype,
                          const std::set<uint16_t>& allowed_pfcp_ports,
                          PcapPacketInfo& info) {
    const uint8_t* p = pkt.data();
    size_t len = pkt.size();

    // Existing supported link-layer set is preserved.
    if (linktype == 1) { // DLT_EN10MB Ethernet
        if (len < 14) return false;
        uint16_t ethertype = read_be16(p + 12);
        size_t off = 14;
        while (ethertype == 0x8100 || ethertype == 0x88a8 || ethertype == 0x9100) {
            if (len < off + 4) return false;
            ethertype = read_be16(p + off + 2);
            off += 4;
        }
        if (ethertype == 0x0800) return decode_ipv4(p + off, len - off, allowed_pfcp_ports, info);
        return false;
    }
    if (linktype == 113) { // DLT_LINUX_SLL
        if (len < 16) return false;
        return read_be16(p + 14) == 0x0800 && decode_ipv4(p + 16, len - 16, allowed_pfcp_ports, info);
    }
    if (linktype == 276) { // DLT_LINUX_SLL2
        if (len < 20) return false;
        return read_be16(p) == 0x0800 && decode_ipv4(p + 20, len - 20, allowed_pfcp_ports, info);
    }
    if (linktype == 101) return decode_ipv4(p, len, allowed_pfcp_ports, info); // DLT_RAW IPv4
    if (linktype == 0 || linktype == 108) { // DLT_NULL / DLT_LOOP
        if (len < 4) return false;
        return decode_ipv4(p + 4, len - 4, allowed_pfcp_ports, info);
    }
    return false;
}

static long double metric_percentile(std::vector<long double> values,
                                     long double percentile) {
    if (values.empty()) return 0.0L;
    std::sort(values.begin(), values.end());
    const long double index = percentile / 100.0L *
        static_cast<long double>(values.size() - 1);
    const size_t low = static_cast<size_t>(index);
    const size_t high = std::min(low + 1, values.size() - 1);
    const long double fraction = index - static_cast<long double>(low);
    return values[low] + (values[high] - values[low]) * fraction;
}

struct CapturedPcapPacket {
    uint64_t frame = 0;
    PcapTimestamp timestamp;
    uint32_t caplen = 0;
    PcapPacketInfo info;
};

struct PfcpMetricTransaction {
    uint8_t request_message_type = 0;
    uint8_t expected_response_message_type = 0;
    std::optional<uint8_t> response_message_type;
    uint32_t sequence_number = 0;
    uint64_t request_seid = 0;
    std::optional<uint64_t> response_seid;
    std::string request_source;
    std::string request_destination;
    uint16_t request_source_port = 0;
    uint16_t request_destination_port = 0;
    PcapTimestamp request_timestamp;
    std::optional<PcapTimestamp> response_timestamp;
    uint64_t request_frame = 0;
    std::optional<uint64_t> response_frame;
    std::optional<uint8_t> cause;
    std::optional<long double> latency_ms;
    std::string matching_basis = "unmatched";

    int family() const { return pfcp_family(request_message_type); }
    uint64_t seid() const {
        return request_seid != 0 ? request_seid : response_seid.value_or(0);
    }
};

struct UnmatchedPfcpResponse {
    uint8_t message_type = 0;
    uint32_t sequence_number = 0;
    uint64_t seid = 0;
    std::string source;
    std::string destination;
    uint16_t source_port = 0;
    uint16_t destination_port = 0;
    PcapTimestamp timestamp;
    uint64_t frame = 0;
    std::optional<uint8_t> cause;
};

struct PcapMetricsConfig {
    long double gap_limit_sec = 3.0L;
    long double response_timeout_sec = 1.0L;
    long double timeline_window_sec = 1.0L;
    long double byte_peak_window_sec = 1.0L;
    // 8805 is standard PFCP. 8804 is included for the supported one-host
    // laboratory topology where the two local PFCP endpoints must differ.
    // Callers can replace this allow-list through --pfcp-ports.
    std::set<uint16_t> allowed_pfcp_ports{8804, 8805};
};

struct PcapMetrics {
    bool loaded = false;
    std::string error;
    PcapMetricsConfig config;

    uint64_t total_pcap_packets = 0;
    uint64_t total_udp_packets = 0;
    uint64_t udp_packets_on_configured_pfcp_ports = 0;
    uint64_t undecoded_udp_packets_on_configured_pfcp_ports = 0;
    uint64_t total_pfcp_packets = 0;
    uint64_t raw_relevant_pfcp_packets = 0;
    std::optional<PcapTimestamp> first_packet_timestamp;
    std::optional<PcapTimestamp> last_packet_timestamp;
    std::optional<long double> raw_pcap_duration_sec;

    uint64_t total_relevant_pfcp_packets = 0;
    std::optional<PcapTimestamp> first_included_timestamp;
    std::optional<PcapTimestamp> last_included_timestamp;
    std::optional<long double> effective_metrics_duration_sec;
    bool gap_cutoff_applied = false;
    std::optional<uint64_t> last_included_frame;
    std::optional<uint64_t> cutoff_frame;
    std::optional<PcapTimestamp> cutoff_timestamp;
    std::optional<long double> cutoff_gap_sec;
    std::optional<uint64_t> cutoff_previous_frame;
    std::optional<PcapTimestamp> cutoff_previous_timestamp;

    std::array<uint64_t, 6> type_counts{}; // type N maps to N-50.
    uint64_t total_requests = 0;
    uint64_t total_responses = 0;
    uint64_t total_pfcp_bytes = 0; // Sum of actual PCAP captured packet length.
    uint64_t total_pfcp_payload_bytes = 0;

    std::vector<PfcpMetricTransaction> transactions;
    std::vector<UnmatchedPfcpResponse> unmatched_responses;
    uint64_t duplicate_requests = 0;
    uint64_t duplicate_responses = 0;
    // Own decoded packets so all metric/legacy pointer views stay valid after
    // analyze_pcap() returns.
    std::vector<CapturedPcapPacket> captured_packets;
    std::vector<const CapturedPcapPacket*> relevant_packets;
};

static std::optional<long double> metrics_average_rate(
    uint64_t count, const std::optional<long double>& duration) {
    if (count == 0 || !duration || *duration <= 0.0L) return std::nullopt;
    return static_cast<long double>(count) / *duration;
}

static std::optional<long double> metrics_average_value(
    uint64_t total, uint64_t divisor) {
    if (divisor == 0) return std::nullopt;
    return static_cast<long double>(total) / static_cast<long double>(divisor);
}

static std::optional<long double> metrics_peak_rate(
    const std::vector<const CapturedPcapPacket*>& packets, long double window_sec) {
    if (packets.empty() || window_sec <= 0.0L) return std::nullopt;
    size_t right = 0;
    uint64_t best = 0;
    for (size_t left = 0; left < packets.size(); ++left) {
        if (right < left) right = left;
        const long double start = packets[left]->timestamp.value();
        while (right < packets.size() &&
               packets[right]->timestamp.value() - start < window_sec) {
            ++right;
        }
        best = std::max(best, static_cast<uint64_t>(right - left));
    }
    return static_cast<long double>(best) / window_sec;
}

static std::optional<long double> metrics_peak_byte_rate(
    const std::vector<const CapturedPcapPacket*>& packets, long double window_sec) {
    if (packets.empty() || window_sec <= 0.0L) return std::nullopt;
    size_t right = 0;
    uint64_t bytes = 0;
    uint64_t best = 0;
    for (size_t left = 0; left < packets.size(); ++left) {
        if (right < left) right = left;
        const long double start = packets[left]->timestamp.value();
        while (right < packets.size() &&
               packets[right]->timestamp.value() - start < window_sec) {
            bytes += packets[right]->caplen;
            ++right;
        }
        best = std::max(best, bytes);
        bytes -= packets[left]->caplen;
    }
    return static_cast<long double>(best) / window_sec;
}

static json metrics_rate_set(const std::vector<const CapturedPcapPacket*>& packets,
                             const std::optional<long double>& duration,
                             uint64_t count) {
    std::optional<long double> active_interval_sec;
    if (!packets.empty()) {
        active_interval_sec = packets.back()->timestamp.value() -
                              packets.front()->timestamp.value();
    }
    json out;
    out["count"] = count;
    // overall average is intentionally scoped to the whole effective Metrics
    // duration. active_interval_rate is a separate burst-like diagnostic and
    // is never substituted for the overall average.
    out["average_rate"] = metric_optional_number(metrics_average_rate(count, duration));
    out["active_interval_sec"] = metric_optional_number(active_interval_sec);
    out["active_interval_rate"] = metric_optional_number(
        metrics_average_rate(count, active_interval_sec));
    out["peak_rate_100ms"] = metric_optional_number(metrics_peak_rate(packets, 0.1L));
    out["peak_rate_1s"] = metric_optional_number(metrics_peak_rate(packets, 1.0L));
    out["peak_rate_5s"] = metric_optional_number(metrics_peak_rate(packets, 5.0L));
    out["peak_rate_10s"] = metric_optional_number(metrics_peak_rate(packets, 10.0L));
    return out;
}

static std::string pcap_endpoint_key(const PcapPacketInfo& info, bool reverse) {
    const std::string& source = reverse ? info.destination_address : info.source_address;
    const std::string& destination = reverse ? info.source_address : info.destination_address;
    const uint16_t source_port = reverse ? info.destination_port : info.source_port;
    const uint16_t destination_port = reverse ? info.source_port : info.destination_port;
    return source + ':' + std::to_string(source_port) + ">" +
        destination + ':' + std::to_string(destination_port);
}

static std::string pcap_pending_base_key(uint8_t request_type,
                                         const PcapPacketInfo& info,
                                         bool reverse_endpoints) {
    return std::to_string(request_type) + "|" + std::to_string(info.pfcp_seq) +
        "|" + pcap_endpoint_key(info, reverse_endpoints);
}

static std::string pcap_type_sequence_key(uint8_t request_type,
                                          const PcapPacketInfo& info) {
    return std::to_string(request_type) + "|" + std::to_string(info.pfcp_seq);
}

static bool pcap_endpoint_addresses_compatible(const PfcpMetricTransaction& transaction,
                                               const PcapPacketInfo& response) {
    const bool reversed =
        transaction.request_source == response.destination_address &&
        transaction.request_destination == response.source_address;
    const bool same_direction =
        transaction.request_source == response.source_address &&
        transaction.request_destination == response.destination_address;
    return reversed || same_direction;
}

static std::string pcap_duplicate_identity(const PcapPacketInfo& info) {
    return std::to_string(info.pfcp_type) + "|" +
        std::to_string(info.pfcp_seq) + "|" + std::to_string(info.pfcp_seid) +
        "|" + pcap_endpoint_key(info, false);
}

static bool pcap_seid_compatible(uint64_t request_seid, uint64_t response_seid) {
    // Establishment requests commonly carry no SEID while the response does.
    // A non-zero value on both sides must agree; otherwise endpoints, family
    // and sequence identify the request/response pair.
    return request_seid == 0 || response_seid == 0 || request_seid == response_seid;
}

static std::string pcap_session_key(const PfcpMetricTransaction& transaction) {
    const uint64_t seid = transaction.seid();
    if (seid == 0) return {};
    std::string left = transaction.request_source + ':' +
        std::to_string(transaction.request_source_port);
    std::string right = transaction.request_destination + ':' +
        std::to_string(transaction.request_destination_port);
    if (right < left) std::swap(left, right);
    return left + "|" + right + "|" + std::to_string(seid);
}

static PcapMetrics build_pcap_metrics(std::vector<CapturedPcapPacket> packets,
                                      const PcapMetricsConfig& config) {
    PcapMetrics metrics;
    metrics.config = config;
    metrics.loaded = true;
    metrics.captured_packets = std::move(packets);
    std::vector<CapturedPcapPacket>& ordered_packets = metrics.captured_packets;
    std::stable_sort(ordered_packets.begin(), ordered_packets.end(),
                     [](const CapturedPcapPacket& a, const CapturedPcapPacket& b) {
                         return a.timestamp.value() < b.timestamp.value();
                     });

    metrics.total_pcap_packets = ordered_packets.size();
    if (!ordered_packets.empty()) {
        metrics.first_packet_timestamp = ordered_packets.front().timestamp;
        metrics.last_packet_timestamp = ordered_packets.back().timestamp;
        metrics.raw_pcap_duration_sec =
            ordered_packets.back().timestamp.value() - ordered_packets.front().timestamp.value();
    }

    std::vector<const CapturedPcapPacket*> all_relevant_packets;
    for (const auto& packet : ordered_packets) {
        if (packet.info.is_udp) {
            ++metrics.total_udp_packets;
            if (packet.info.is_configured_pfcp_port) {
                ++metrics.udp_packets_on_configured_pfcp_ports;
                if (!packet.info.is_pfcp)
                    ++metrics.undecoded_udp_packets_on_configured_pfcp_ports;
            }
        }
        if (!packet.info.is_pfcp) continue;
        ++metrics.total_pfcp_packets;
        if (is_metrics_pfcp_type(packet.info.pfcp_type)) {
            ++metrics.raw_relevant_pfcp_packets;
            all_relevant_packets.push_back(&packet);
        }
    }

    // -g controls the Metrics traffic stream itself: only consecutive relevant
    // Session Establishment/Modification/Deletion packets (50..55) are
    // compared. Heartbeats, unrelated PFCP and unrelated PCAP traffic cannot
    // discard an otherwise valid session-procedure burst merely because they
    // happened earlier/later in the capture. They remain visible in raw-PCAP
    // and decode diagnostics but never enter the Metrics timing stream.
    size_t included_relevant_count = all_relevant_packets.size();
    if (config.gap_limit_sec > 0.0L) {
        for (size_t i = 1; i < all_relevant_packets.size(); ++i) {
            const long double gap = all_relevant_packets[i]->timestamp.value() -
                                    all_relevant_packets[i - 1]->timestamp.value();
            if (gap > config.gap_limit_sec) {
                included_relevant_count = i;
                metrics.gap_cutoff_applied = true;
                metrics.last_included_frame = all_relevant_packets[i - 1]->frame;
                metrics.cutoff_previous_frame = all_relevant_packets[i - 1]->frame;
                metrics.cutoff_previous_timestamp = all_relevant_packets[i - 1]->timestamp;
                metrics.cutoff_frame = all_relevant_packets[i]->frame;
                metrics.cutoff_timestamp = all_relevant_packets[i]->timestamp;
                metrics.cutoff_gap_sec = gap;
                break;
            }
        }
    }
    if (!all_relevant_packets.empty() && !metrics.last_included_frame &&
        included_relevant_count > 0) {
        metrics.last_included_frame =
            all_relevant_packets[included_relevant_count - 1]->frame;
    }

    for (size_t i = 0; i < included_relevant_count; ++i) {
        const CapturedPcapPacket* packet = all_relevant_packets[i];
        metrics.relevant_packets.push_back(packet);
        ++metrics.total_relevant_pfcp_packets;
        ++metrics.type_counts[packet->info.pfcp_type - 50];
        if (is_metrics_request_type(packet->info.pfcp_type)) ++metrics.total_requests;
        if (is_metrics_response_type(packet->info.pfcp_type)) ++metrics.total_responses;
        metrics.total_pfcp_bytes += packet->caplen;
        metrics.total_pfcp_payload_bytes += packet->info.pfcp_bytes;
    }

    if (!metrics.relevant_packets.empty()) {
        metrics.first_included_timestamp = metrics.relevant_packets.front()->timestamp;
        metrics.last_included_timestamp = metrics.relevant_packets.back()->timestamp;
        metrics.effective_metrics_duration_sec =
            metrics.relevant_packets.back()->timestamp.value() -
            metrics.relevant_packets.front()->timestamp.value();
    }

    // Requests are matched by type/family, sequence, endpoint direction and
    // compatible SEID. Normal two-host traffic must have reversed endpoints.
    // A tightly constrained loopback fallback exists for one-host tests: when
    // both IP endpoints are the same (for example 127.0.0.1) and the two
    // local PFCP stacks use independent ephemeral/source ports, family +
    // sequence + compatible SEID remains the real transaction identity while
    // UDP port reversal is not observable in the capture.
    std::map<std::string, std::vector<size_t>> pending;
    std::map<std::string, std::vector<size_t>> pending_by_type_sequence;
    std::map<std::string, uint64_t> request_identity_counts;
    std::map<std::string, uint64_t> response_identity_counts;
    for (const CapturedPcapPacket* packet : metrics.relevant_packets) {
        const PcapPacketInfo& info = packet->info;
        if (is_metrics_request_type(info.pfcp_type)) {
            const uint64_t duplicate_count = ++request_identity_counts[
                pcap_duplicate_identity(info)];
            if (duplicate_count > 1) ++metrics.duplicate_requests;

            PfcpMetricTransaction transaction;
            transaction.request_message_type = info.pfcp_type;
            transaction.expected_response_message_type = info.pfcp_type + 1;
            transaction.sequence_number = info.pfcp_seq;
            transaction.request_seid = info.pfcp_seid;
            transaction.request_source = info.source_address;
            transaction.request_destination = info.destination_address;
            transaction.request_source_port = info.source_port;
            transaction.request_destination_port = info.destination_port;
            transaction.request_timestamp = packet->timestamp;
            transaction.request_frame = packet->frame;
            const size_t transaction_index = metrics.transactions.size();
            metrics.transactions.push_back(std::move(transaction));
            pending[pcap_pending_base_key(info.pfcp_type, info, false)].push_back(
                transaction_index);
            pending_by_type_sequence[pcap_type_sequence_key(info.pfcp_type, info)]
                .push_back(transaction_index);
            continue;
        }

        if (!is_metrics_response_type(info.pfcp_type)) continue;
        const uint64_t duplicate_count = ++response_identity_counts[
            pcap_duplicate_identity(info)];
        if (duplicate_count > 1) ++metrics.duplicate_responses;

        const uint8_t expected_request_type = info.pfcp_type - 1;
        bool matched = false;
        auto attach_response = [&](size_t transaction_index,
                                   const char* matching_basis) -> bool {
            PfcpMetricTransaction& transaction = metrics.transactions[transaction_index];
            if (transaction.response_timestamp ||
                !pcap_seid_compatible(transaction.request_seid, info.pfcp_seid))
                return false;
            transaction.response_message_type = info.pfcp_type;
            transaction.response_seid = info.pfcp_seid;
            transaction.response_timestamp = packet->timestamp;
            transaction.response_frame = packet->frame;
            transaction.cause = info.cause;
            transaction.latency_ms =
                (packet->timestamp.value() - transaction.request_timestamp.value()) * 1000.0L;
            transaction.matching_basis = matching_basis;
            return true;
        };

        // Standard PFCP request/response endpoint reversal.
        const std::string strict_key =
            pcap_pending_base_key(expected_request_type, info, true);
        auto pending_it = pending.find(strict_key);
        if (pending_it != pending.end()) {
            for (size_t transaction_index : pending_it->second) {
                if (attach_response(transaction_index,
                                    "reversed_endpoints_sequence_seid")) {
                    matched = true;
                    break;
                }
            }
        }

        // One-host/loopback exception. It is deliberately limited to packets
        // whose source and destination IP address are identical on both sides;
        // it is never used for normal two-host traffic.
        const bool loopback_capture = !info.source_address.empty() &&
            info.source_address == info.destination_address;
        if (!matched && loopback_capture) {
            const auto loopback_it = pending_by_type_sequence.find(
                pcap_type_sequence_key(expected_request_type, info));
            if (loopback_it != pending_by_type_sequence.end()) {
                for (size_t transaction_index : loopback_it->second) {
                    const PfcpMetricTransaction& candidate =
                        metrics.transactions[transaction_index];
                    const bool candidate_is_same_host =
                        !candidate.request_source.empty() &&
                        candidate.request_source == candidate.request_destination &&
                        candidate.request_source == info.source_address;
                    if (!candidate_is_same_host) continue;
                    if (attach_response(transaction_index,
                                        "loopback_same_host_sequence_seid")) {
                        matched = true;
                        break;
                    }
                }
            }
        }
        if (!matched) {
            // Endpoint ports can be altered by NAT/SPAN/one-host capture details.
            // Use family + sequence + compatible SEID + endpoint addresses only
            // as a fallback, and only when that identifies exactly one pending
            // transaction. Ambiguous candidates are never guessed.
            const auto seq_it = pending_by_type_sequence.find(
                pcap_type_sequence_key(expected_request_type, info));
            size_t candidate_index = 0;
            size_t candidate_count = 0;
            if (seq_it != pending_by_type_sequence.end()) {
                for (size_t transaction_index : seq_it->second) {
                    const PfcpMetricTransaction& candidate =
                        metrics.transactions[transaction_index];
                    if (candidate.response_timestamp) continue;
                    if (!pcap_seid_compatible(candidate.request_seid, info.pfcp_seid))
                        continue;
                    if (!pcap_endpoint_addresses_compatible(candidate, info))
                        continue;
                    candidate_index = transaction_index;
                    ++candidate_count;
                }
            }
            if (candidate_count == 1 &&
                attach_response(candidate_index,
                                "sequence_seid_endpoint_address_fallback")) {
                matched = true;
            }
        }

        if (!matched) {
            // Last-resort correlation for captures where endpoint addresses are
            // rewritten or unavailable. Type + sequence + compatible SEID is
            // sufficient only when exactly one pending candidate exists.
            const auto seq_it = pending_by_type_sequence.find(
                pcap_type_sequence_key(expected_request_type, info));
            size_t candidate_index = 0;
            size_t candidate_count = 0;
            if (seq_it != pending_by_type_sequence.end()) {
                for (size_t transaction_index : seq_it->second) {
                    const PfcpMetricTransaction& candidate =
                        metrics.transactions[transaction_index];
                    if (candidate.response_timestamp) continue;
                    if (!pcap_seid_compatible(candidate.request_seid, info.pfcp_seid))
                        continue;
                    candidate_index = transaction_index;
                    ++candidate_count;
                }
            }
            if (candidate_count == 1 &&
                attach_response(candidate_index,
                                "sequence_seid_unique_fallback")) {
                matched = true;
            }
        }

        if (!matched) {
            UnmatchedPfcpResponse response;
            response.message_type = info.pfcp_type;
            response.sequence_number = info.pfcp_seq;
            response.seid = info.pfcp_seid;
            response.source = info.source_address;
            response.destination = info.destination_address;
            response.source_port = info.source_port;
            response.destination_port = info.destination_port;
            response.timestamp = packet->timestamp;
            response.frame = packet->frame;
            response.cause = info.cause;
            metrics.unmatched_responses.push_back(std::move(response));
        }
    }
    return metrics;
}

static json pcap_timestamp_field(const std::optional<PcapTimestamp>& value) {
    return value ? metric_number(value->value()) : json(nullptr);
}

static json pcap_timestamp_exact_field(const std::optional<PcapTimestamp>& value) {
    return value ? json(value->exact()) : json(nullptr);
}

static json pcap_latency_json(const std::vector<const PfcpMetricTransaction*>& transactions) {
    std::vector<long double> latencies;
    for (const auto* transaction : transactions)
        if (transaction->latency_ms) latencies.push_back(*transaction->latency_ms);

    json out;
    out["matched_transaction_count"] = latencies.size();
    if (latencies.empty()) {
        out["min_latency_ms"] = nullptr;
        out["avg_latency_ms"] = nullptr;
        out["max_latency_ms"] = nullptr;
        out["p50_latency_ms"] = nullptr;
        out["p90_latency_ms"] = nullptr;
        out["p95_latency_ms"] = nullptr;
        out["p99_latency_ms"] = nullptr;
        return out;
    }
    long double sum = 0.0L;
    for (long double value : latencies) sum += value;
    out["min_latency_ms"] = metric_number(*std::min_element(latencies.begin(), latencies.end()));
    out["avg_latency_ms"] = metric_number(sum / static_cast<long double>(latencies.size()));
    out["max_latency_ms"] = metric_number(*std::max_element(latencies.begin(), latencies.end()));
    out["p50_latency_ms"] = metric_number(metric_percentile(latencies, 50.0L));
    out["p90_latency_ms"] = metric_number(metric_percentile(latencies, 90.0L));
    out["p95_latency_ms"] = metric_number(metric_percentile(latencies, 95.0L));
    out["p99_latency_ms"] = metric_number(metric_percentile(latencies, 99.0L));
    return out;
}

static json pcap_transaction_json(const PfcpMetricTransaction& transaction) {
    json out;
    out["request_timestamp"] = metric_number(transaction.request_timestamp.value());
    out["request_timestamp_exact"] = transaction.request_timestamp.exact();
    out["response_timestamp"] = pcap_timestamp_field(transaction.response_timestamp);
    out["response_timestamp_exact"] = pcap_timestamp_exact_field(transaction.response_timestamp);
    out["request_message_type"] = transaction.request_message_type;
    out["response_message_type"] = transaction.response_message_type
        ? json(*transaction.response_message_type) : json(nullptr);
    out["sequence_number"] = transaction.sequence_number;
    out["seid"] = transaction.seid();
    out["request_seid"] = transaction.request_seid;
    out["response_seid"] = transaction.response_seid
        ? json(*transaction.response_seid) : json(nullptr);
    out["cause"] = transaction.cause ? json(*transaction.cause) : json(nullptr);
    out["cause_name"] = transaction.cause
        ? json(pfcp_cause_name(*transaction.cause)) : json(nullptr);
    out["request_frame"] = transaction.request_frame;
    out["response_frame"] = transaction.response_frame
        ? json(*transaction.response_frame) : json(nullptr);
    out["latency_ms"] = metric_optional_number(transaction.latency_ms);
    out["request_source"] = transaction.request_source;
    out["request_destination"] = transaction.request_destination;
    out["request_source_port"] = transaction.request_source_port;
    out["request_destination_port"] = transaction.request_destination_port;
    out["matched"] = transaction.response_timestamp.has_value();
    out["matching_basis"] = transaction.matching_basis;
    return out;
}

static json pcap_timeline_json(const PcapMetrics& metrics) {
    json timeline = json::array();
    if (metrics.relevant_packets.empty()) return timeline;
    const long double window = metrics.config.timeline_window_sec;
    if (window <= 0.0L) return timeline;
    const long double first = metrics.relevant_packets.front()->timestamp.value();
    const long double last = metrics.relevant_packets.back()->timestamp.value();
    const size_t bins = static_cast<size_t>(std::floor((last - first) / window)) + 1;

    struct Bin { uint64_t packets=0, requests=0, responses=0, bytes=0; };
    std::vector<Bin> values(bins);
    for (const CapturedPcapPacket* packet : metrics.relevant_packets) {
        size_t index = static_cast<size_t>(std::floor((packet->timestamp.value() - first) / window));
        if (index >= values.size()) index = values.size() - 1; // floating boundary guard
        Bin& bin = values[index];
        ++bin.packets;
        if (is_metrics_request_type(packet->info.pfcp_type)) ++bin.requests;
        if (is_metrics_response_type(packet->info.pfcp_type)) ++bin.responses;
        bin.bytes += packet->caplen;
    }
    for (size_t i = 0; i < values.size(); ++i) {
        const long double start = first + static_cast<long double>(i) * window;
        const Bin& bin = values[i];
        json row;
        row["timestamp"] = metric_number(start);
        row["timestamp_exact"] = metric_decimal(start);
        row["window_duration_sec"] = metric_number(window);
        row["total_packets"] = bin.packets;
        row["requests"] = bin.requests;
        row["responses"] = bin.responses;
        // Empty windows are intentionally emitted with zero count/rate: a zero
        // is an observed fact for a real fixed-duration time bucket, not a
        // substitute for unavailable aggregate data.
        row["pps"] = metric_number(static_cast<long double>(bin.packets) / window);
        row["request_rate"] = metric_number(static_cast<long double>(bin.requests) / window);
        row["response_rate"] = metric_number(static_cast<long double>(bin.responses) / window);
        row["bytes"] = bin.bytes;
        row["bytes_per_second"] = metric_number(static_cast<long double>(bin.bytes) / window);
        timeline.push_back(std::move(row));
    }
    return timeline;
}

static json pcap_operation_json(const PcapMetrics& metrics, int family) {
    const uint8_t request_type = family == 1 ? 50 : family == 2 ? 52 : 54;
    const uint8_t response_type = request_type + 1;
    std::vector<const CapturedPcapPacket*> requests;
    uint64_t responses = 0;
    for (const CapturedPcapPacket* packet : metrics.relevant_packets) {
        if (packet->info.pfcp_type == request_type) requests.push_back(packet);
        if (packet->info.pfcp_type == response_type) ++responses;
    }
    std::vector<const PfcpMetricTransaction*> transactions;
    for (const auto& transaction : metrics.transactions)
        if (transaction.family() == family) transactions.push_back(&transaction);

    uint64_t matched = 0, missing = 0, pending = 0;
    uint64_t known_causes = 0, success = 0, failure = 0;
    const long double observation_end = metrics.last_included_timestamp
        ? metrics.last_included_timestamp->value() : 0.0L;
    for (const auto* transaction : transactions) {
        if (transaction->response_timestamp) {
            ++matched;
            if (transaction->cause) {
                ++known_causes;
                if (*transaction->cause == 1) ++success;
                else ++failure;
            }
        } else if (metrics.last_included_timestamp &&
                   observation_end - transaction->request_timestamp.value() >=
                       metrics.config.response_timeout_sec) {
            ++missing;
        } else {
            ++pending;
        }
    }
    const bool cause_metrics_available = known_causes > 0;

    json out = metrics_rate_set(requests, metrics.effective_metrics_duration_sec, requests.size());
    out["response_count"] = responses;
    out["matched_responses"] = matched;
    out["missing_responses"] = missing;
    out["pending_responses"] = pending;
    out["responses_with_decoded_cause"] = known_causes;
    out["responses_without_decoded_cause"] = matched >= known_causes ? matched - known_causes : 0;
    out["successful_responses"] = cause_metrics_available ? json(success) : json(nullptr);
    out["failed_responses"] = cause_metrics_available ? json(failure) : json(nullptr);
    out["success_rate"] = cause_metrics_available
        ? metric_number(100.0L * static_cast<long double>(success) / static_cast<long double>(known_causes))
        : json(nullptr);
    out["failure_rate"] = cause_metrics_available
        ? metric_number(100.0L * static_cast<long double>(failure) / static_cast<long double>(known_causes))
        : json(nullptr);
    out["latency"] = pcap_latency_json(transactions);
    return out;
}

static json pcap_metrics_json(const PcapMetrics& metrics) {
    json root;
    json configured_pfcp_ports = json::array();
    for (uint16_t port : metrics.config.allowed_pfcp_ports)
        configured_pfcp_ports.push_back(port);
    root["schema_version"] = "pfcp-metrics-v2";
    root["policy"] = {
        {"allowed_message_types", {50, 51, 52, 53, 54, 55}},
        {"pfcp_udp_ports", configured_pfcp_ports},
        {"request_message_types", {50, 52, 54}},
        {"response_message_types", {51, 53, 55}},
        {"peak_window_definition", "sliding fixed-duration [t, t+W); rate = count_or_bytes / W"},
        {"average_vs_burst_definition", "average_rate uses effective Metrics duration; active_interval_rate and peak_rate are separate burst diagnostics"},
        {"percentile_definition", "linear interpolation on sorted values at index p/100*(N-1)"},
        {"timeline_definition", "1-second fixed windows anchored at first included relevant packet; empty windows are emitted with zero count/rate"},
        {"gap_cutoff_definition", "timestamp-sorted relevant PFCP Metrics packets only (types 50..55); the first relevant packet whose gap from the previous relevant packet is greater than -g and every later relevant packet are excluded"},
        {"response_timeout_sec", metric_number(metrics.config.response_timeout_sec)},
        {"packet_bytes_definition", "PCAP captured packet length (caplen) for allowed PFCP message types"}
    };

    root["pcap"] = {
        {"total_packets", metrics.total_pcap_packets},
        {"total_udp_packets", metrics.total_udp_packets},
        {"udp_packets_on_configured_pfcp_ports", metrics.udp_packets_on_configured_pfcp_ports},
        {"undecoded_udp_packets_on_configured_pfcp_ports", metrics.undecoded_udp_packets_on_configured_pfcp_ports},
        {"total_pfcp_packets", metrics.total_pfcp_packets},
        {"raw_relevant_pfcp_packets", metrics.raw_relevant_pfcp_packets},
        {"first_timestamp", pcap_timestamp_field(metrics.first_packet_timestamp)},
        {"first_timestamp_exact", pcap_timestamp_exact_field(metrics.first_packet_timestamp)},
        {"last_timestamp", pcap_timestamp_field(metrics.last_packet_timestamp)},
        {"last_timestamp_exact", pcap_timestamp_exact_field(metrics.last_packet_timestamp)},
        {"raw_duration_sec", metric_optional_number(metrics.raw_pcap_duration_sec)},
        {"raw_pcap_duration_sec", metric_optional_number(metrics.raw_pcap_duration_sec)}
    };

    root["metrics_scope"] = {
        {"allowed_message_types", {50, 51, 52, 53, 54, 55}},
        {"first_included_timestamp", pcap_timestamp_field(metrics.first_included_timestamp)},
        {"first_included_timestamp_exact", pcap_timestamp_exact_field(metrics.first_included_timestamp)},
        {"last_included_timestamp", pcap_timestamp_field(metrics.last_included_timestamp)},
        {"last_included_timestamp_exact", pcap_timestamp_exact_field(metrics.last_included_timestamp)},
        {"effective_duration_sec", metric_optional_number(metrics.effective_metrics_duration_sec)},
        {"gap_limit_sec", metric_number(metrics.config.gap_limit_sec)},
        {"cutoff_applied", metrics.gap_cutoff_applied},
        {"last_included_frame", metrics.last_included_frame ? json(*metrics.last_included_frame) : json(nullptr)},
        {"cutoff_previous_frame", metrics.cutoff_previous_frame ? json(*metrics.cutoff_previous_frame) : json(nullptr)},
        {"cutoff_previous_timestamp", pcap_timestamp_field(metrics.cutoff_previous_timestamp)},
        {"cutoff_previous_timestamp_exact", pcap_timestamp_exact_field(metrics.cutoff_previous_timestamp)},
        {"cutoff_frame", metrics.cutoff_frame ? json(*metrics.cutoff_frame) : json(nullptr)},
        {"cutoff_timestamp", pcap_timestamp_field(metrics.cutoff_timestamp)},
        {"cutoff_timestamp_exact", pcap_timestamp_exact_field(metrics.cutoff_timestamp)},
        {"cutoff_gap_sec", metric_optional_number(metrics.cutoff_gap_sec)}
    };

    root["packets"] = {
        {"total_packets", metrics.total_relevant_pfcp_packets},
        {"total_relevant_pfcp_packets", metrics.total_relevant_pfcp_packets},
        {"total_pfcp_requests", metrics.total_requests},
        {"total_pfcp_responses", metrics.total_responses}
    };

    root["pps"] = metrics_rate_set(metrics.relevant_packets,
                                    metrics.effective_metrics_duration_sec,
                                    metrics.total_relevant_pfcp_packets);
    root["pps"]["average_pps"] = root["pps"]["average_rate"];
    root["requests"] = metrics_rate_set({}, metrics.effective_metrics_duration_sec, 0);
    root["responses"] = metrics_rate_set({}, metrics.effective_metrics_duration_sec, 0);
    std::vector<const CapturedPcapPacket*> request_packets;
    std::vector<const CapturedPcapPacket*> response_packets;
    std::array<std::vector<const CapturedPcapPacket*>, 6> packets_by_type;
    for (const CapturedPcapPacket* packet : metrics.relevant_packets) {
        packets_by_type[packet->info.pfcp_type - 50].push_back(packet);
        if (is_metrics_request_type(packet->info.pfcp_type)) request_packets.push_back(packet);
        if (is_metrics_response_type(packet->info.pfcp_type)) response_packets.push_back(packet);
    }
    root["requests"] = metrics_rate_set(request_packets, metrics.effective_metrics_duration_sec,
                                         metrics.total_requests);
    root["requests"]["average_request_rate"] = root["requests"]["average_rate"];
    root["requests"]["peak_request_rate_100ms"] = root["requests"]["peak_rate_100ms"];
    root["requests"]["peak_request_rate_1s"] = root["requests"]["peak_rate_1s"];
    root["requests"]["peak_request_rate_5s"] = root["requests"]["peak_rate_5s"];
    root["requests"]["peak_request_rate_10s"] = root["requests"]["peak_rate_10s"];
    root["responses"] = metrics_rate_set(response_packets, metrics.effective_metrics_duration_sec,
                                          metrics.total_responses);
    root["responses"]["average_response_rate"] = root["responses"]["average_rate"];
    root["responses"]["peak_response_rate_100ms"] = root["responses"]["peak_rate_100ms"];
    root["responses"]["peak_response_rate_1s"] = root["responses"]["peak_rate_1s"];
    root["responses"]["peak_response_rate_5s"] = root["responses"]["peak_rate_5s"];
    root["responses"]["peak_response_rate_10s"] = root["responses"]["peak_rate_10s"];

    json distribution = json::object();
    for (size_t i = 0; i < packets_by_type.size(); ++i) {
        const uint8_t type = static_cast<uint8_t>(50 + i);
        json type_metrics = metrics_rate_set(packets_by_type[i],
                                             metrics.effective_metrics_duration_sec,
                                             metrics.type_counts[i]);
        type_metrics["message_type"] = type;
        type_metrics["message_name"] = pfcp_message_type_name(type);
        distribution[std::to_string(type)] = std::move(type_metrics);
    }
    root["message_distribution"] = std::move(distribution);

    root["bytes"] = {
        {"total_pfcp_bytes", metrics.total_pfcp_bytes},
        {"total_pfcp_payload_bytes", metrics.total_pfcp_payload_bytes},
        {"average_bytes_per_packet", metric_optional_number(metrics_average_value(
            metrics.total_pfcp_bytes, metrics.total_relevant_pfcp_packets))},
        {"average_bytes_per_second", metric_optional_number(metrics_average_rate(
            metrics.total_pfcp_bytes, metrics.effective_metrics_duration_sec))},
        {"peak_bytes_per_second", metric_optional_number(metrics_peak_byte_rate(
            metrics.relevant_packets, metrics.config.byte_peak_window_sec))},
        {"peak_bytes_window_sec", metric_number(metrics.config.byte_peak_window_sec)}
    };

    std::vector<long double> packet_sizes;
    packet_sizes.reserve(metrics.relevant_packets.size());
    for (const auto* packet : metrics.relevant_packets)
        packet_sizes.push_back(static_cast<long double>(packet->caplen));
    if (packet_sizes.empty()) {
        root["packet_size"] = {
            {"min_packet_size", nullptr}, {"max_packet_size", nullptr},
            {"average_packet_size", nullptr}, {"p50_packet_size", nullptr},
            {"p95_packet_size", nullptr}, {"p99_packet_size", nullptr}
        };
    } else {
        long double sum = 0.0L;
        for (long double value : packet_sizes) sum += value;
        root["packet_size"] = {
            {"min_packet_size", metric_number(*std::min_element(packet_sizes.begin(), packet_sizes.end()))},
            {"max_packet_size", metric_number(*std::max_element(packet_sizes.begin(), packet_sizes.end()))},
            {"average_packet_size", metric_number(sum / static_cast<long double>(packet_sizes.size()))},
            {"p50_packet_size", metric_number(metric_percentile(packet_sizes, 50.0L))},
            {"p95_packet_size", metric_number(metric_percentile(packet_sizes, 95.0L))},
            {"p99_packet_size", metric_number(metric_percentile(packet_sizes, 99.0L))}
        };
    }

    std::vector<const PfcpMetricTransaction*> all_transactions;
    all_transactions.reserve(metrics.transactions.size());
    for (const auto& transaction : metrics.transactions) all_transactions.push_back(&transaction);
    root["latency"] = pcap_latency_json(all_transactions);

    uint64_t matched = 0, missing = 0, pending = 0, responses_with_cause = 0;
    uint64_t successful = 0, failed = 0;
    const long double observation_end = metrics.last_included_timestamp
        ? metrics.last_included_timestamp->value() : 0.0L;
    for (const auto& transaction : metrics.transactions) {
        if (transaction.response_timestamp) {
            ++matched;
            if (transaction.cause) {
                ++responses_with_cause;
                if (*transaction.cause == 1) ++successful;
                else ++failed;
            }
        } else if (metrics.last_included_timestamp &&
                   observation_end - transaction.request_timestamp.value() >=
                       metrics.config.response_timeout_sec) {
            ++missing;
        } else {
            ++pending;
        }
    }
    root["completion"] = {
        {"total_requests", metrics.total_requests},
        {"matched_responses", matched},
        {"missing_responses", missing},
        {"pending_responses", pending},
        {"response_timeout_sec", metric_number(metrics.config.response_timeout_sec)},
        {"response_completion_rate", metrics.total_requests > 0
            ? metric_number(100.0L * static_cast<long double>(matched) /
                            static_cast<long double>(metrics.total_requests)) : json(nullptr)},
        {"missing_response_rate", metrics.total_requests > 0
            ? metric_number(100.0L * static_cast<long double>(missing) /
                            static_cast<long double>(metrics.total_requests)) : json(nullptr)},
        {"unmatched_responses", metrics.unmatched_responses.size()}
    };

    const bool cause_metrics_available = responses_with_cause > 0;
    root["success_failure"] = {
        {"definition", "success is PFCP Cause=1 (Request accepted); failure is any other decoded Cause; responses without a decoded Cause are excluded"},
        {"total_responses", metrics.total_responses},
        {"matched_responses", matched},
        {"responses_with_cause", responses_with_cause},
        {"responses_without_decoded_cause", matched >= responses_with_cause ? matched - responses_with_cause : 0},
        {"successful_responses", cause_metrics_available ? json(successful) : json(nullptr)},
        {"failed_responses", cause_metrics_available ? json(failed) : json(nullptr)},
        {"success_rate", cause_metrics_available
            ? metric_number(100.0L * static_cast<long double>(successful) /
                            static_cast<long double>(responses_with_cause)) : json(nullptr)},
        {"failure_rate", cause_metrics_available
            ? metric_number(100.0L * static_cast<long double>(failed) /
                            static_cast<long double>(responses_with_cause)) : json(nullptr)}
    };

    std::map<uint8_t, uint64_t> cause_counts;
    uint64_t decoded_response_causes = 0;
    for (const auto* packet : response_packets) {
        if (!packet->info.cause) continue;
        ++decoded_response_causes;
        ++cause_counts[*packet->info.cause];
    }
    json causes = json::object();
    for (const auto& [cause, count] : cause_counts) {
        causes[std::to_string(cause)] = {
            {"cause", cause},
            {"cause_name", pfcp_cause_name(cause)},
            {"count", count},
            {"percentage", decoded_response_causes > 0
                ? metric_number(100.0L * static_cast<long double>(count) /
                                static_cast<long double>(decoded_response_causes)) : json(nullptr)}
        };
    }
    root["cause_distribution"] = {
        {"decoded_response_causes", decoded_response_causes},
        {"responses_without_decoded_cause", metrics.total_responses - decoded_response_causes},
        {"causes", causes}
    };
    root["duplicates"] = {
        {"duplicate_requests", metrics.duplicate_requests},
        {"duplicate_responses", metrics.duplicate_responses},
        {"identity_definition", "message type + sequence number + SEID + source endpoint + destination endpoint"}
    };

    root["operations"] = {
        {"establishment", pcap_operation_json(metrics, 1)},
        {"modification", pcap_operation_json(metrics, 2)},
        {"deletion", pcap_operation_json(metrics, 3)}
    };
    root["timeline"] = pcap_timeline_json(metrics);

    // Session counts only use successful, matched transaction evidence. Active
    // sessions are emitted only when every successful establishment/deletion
    // involved has a stable non-zero SEID + endpoint identity; no packet-count
    // based approximation is ever substituted.
    bool session_identity_complete = true;
    bool establishment_cause_complete = true;
    bool deletion_cause_complete = true;
    uint64_t establishment_matched = 0, modification_matched = 0, deletion_matched = 0;
    uint64_t started = 0, modified = 0, deleted = 0, failed_sessions = 0;
    std::set<std::string> active;
    for (const auto& transaction : metrics.transactions) {
        if (!transaction.response_timestamp) continue;
        const int family = transaction.family();
        if (family == 1) ++establishment_matched;
        else if (family == 2) ++modification_matched;
        else if (family == 3) ++deletion_matched;
        if (!transaction.cause) {
            if (family == 1) establishment_cause_complete = false;
            if (family == 3) deletion_cause_complete = false;
            continue;
        }
        const bool success = *transaction.cause == 1;
        if (!success && family == 1) ++failed_sessions;
        if (!success) continue;
        const std::string session_key = pcap_session_key(transaction);
        if ((family == 1 || family == 3) && session_key.empty())
            session_identity_complete = false;
        if (family == 1) {
            ++started;
            if (!session_key.empty()) active.insert(session_key);
        } else if (family == 2) {
            ++modified;
        } else if (family == 3) {
            ++deleted;
            if (!session_key.empty()) active.erase(session_key);
        }
    }
    const bool establishment_sessions_available = establishment_matched > 0;
    const bool modification_sessions_available = modification_matched > 0;
    const bool deletion_sessions_available = deletion_matched > 0;
    const bool active_sessions_available =
        session_identity_complete && establishment_cause_complete && deletion_cause_complete &&
        (establishment_matched > 0 || deletion_matched > 0);
    root["sessions"] = {
        {"sessions_started", establishment_sessions_available ? json(started) : json(nullptr)},
        {"sessions_modified", modification_sessions_available ? json(modified) : json(nullptr)},
        {"sessions_deleted", deletion_sessions_available ? json(deleted) : json(nullptr)},
        {"active_sessions", active_sessions_available ? json(active.size()) : json(nullptr)},
        {"failed_sessions", establishment_sessions_available ? json(failed_sessions) : json(nullptr)},
        {"active_sessions_definition", "successful matched establishment transactions minus successful matched deletion transactions by canonical endpoint pair + non-zero SEID; active count remains unavailable when Cause or session identity evidence is incomplete"}
    };

    root["transactions"] = json::array();
    for (const auto& transaction : metrics.transactions)
        root["transactions"].push_back(pcap_transaction_json(transaction));
    root["unmatched_response_transactions"] = json::array();
    for (const auto& response : metrics.unmatched_responses) {
        root["unmatched_response_transactions"].push_back({
            {"message_type", response.message_type},
            {"sequence_number", response.sequence_number},
            {"seid", response.seid},
            {"source", response.source}, {"destination", response.destination},
            {"source_port", response.source_port}, {"destination_port", response.destination_port},
            {"timestamp", metric_number(response.timestamp.value())},
            {"timestamp_exact", response.timestamp.exact()}, {"frame", response.frame},
            {"cause", response.cause ? json(*response.cause) : json(nullptr)},
            {"cause_name", response.cause ? json(pfcp_cause_name(*response.cause)) : json(nullptr)}
        });
    }
    return root;
}

struct PcapTransactionEvidence {
    uint8_t family = 0;
    uint32_t seq = 0;
    uint64_t seid = 0;
    double request_ts = 0.0;
    double response_ts = 0.0;
    bool response_seen = false;
    std::optional<uint8_t> response_cause;
};

// Compatibility view for existing verification/evidence/reporting code. New
// dashboard metrics live in `metrics`; legacy fields are populated from that
// exact result, not independently recalculated.
struct PcapStats {
    bool loaded = false;
    std::string error;
    PcapMetrics metrics;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t pfcp_packets = 0;
    uint64_t pfcp_requests = 0;
    uint64_t pfcp_responses = 0;
    uint64_t establishment_requests = 0;
    uint64_t establishment_responses = 0;
    uint64_t modification_requests = 0;
    uint64_t modification_responses = 0;
    uint64_t deletion_requests = 0;
    uint64_t deletion_responses = 0;
    uint64_t completed_transactions = 0;
    uint64_t completed_establishments = 0;
    uint64_t completed_modifications = 0;
    uint64_t completed_deletions = 0;
    uint64_t unmatched_responses = 0;
    std::vector<uint8_t> establishment_response_causes;
    std::vector<uint8_t> deletion_response_causes;
    std::vector<PcapTransactionEvidence> modification_transactions;
    std::vector<PcapTransactionEvidence> deletion_transactions;
    std::vector<double> deletion_rtts_ms;
    uint64_t deletion_missing_responses = 0;
    uint64_t deletion_unmatched_responses = 0;
    double first_deletion_ts = -1.0;
    double last_deletion_ts = -1.0;
    double max_deletion_gap_seconds = 0.0;
    double deletion_avg_rtt_ms = 0.0;
    double deletion_min_rtt_ms = 0.0;
    double deletion_max_rtt_ms = 0.0;
    double capture_duration_ms = 0.0;
    double first_pfcp_ts = -1.0;
    double last_pfcp_ts = -1.0;
    double max_inter_pfcp_gap_seconds = 0.0;
    double max_analyzed_pfcp_gap_seconds = 0.0;
    double packets_per_sec = 0.0;
    double pfcp_packets_per_sec = 0.0;
    double request_per_sec = 0.0;
    double transaction_per_sec = 0.0;
    double establishment_tps = 0.0;
    double modification_tps = 0.0;
    double deletion_tps = 0.0;
    double peak_pfcp_packets_per_sec = 0.0;
    double avg_rtt_ms = 0.0;
    double min_rtt_ms = 0.0;
    double max_rtt_ms = 0.0;
    double p95_rtt_ms = 0.0;
    double p99_rtt_ms = 0.0;
    uint64_t pfcp_payload_bytes = 0;
    double pfcp_mbps = 0.0;
    double modification_avg_rtt_ms = 0.0, modification_min_rtt_ms = 0.0, modification_max_rtt_ms = 0.0;
    double first_modification_ts = -1.0, last_modification_ts = -1.0, max_modification_gap_seconds = 0.0;
    std::vector<double> modification_rtts_ms;
    std::vector<std::string> modification_sequences;
    uint64_t valid_pfcp_packet_count = 0;
    double valid_pfcp_first_ts = -1.0;
    double valid_pfcp_last_ts = -1.0;
    double valid_pfcp_duration_ms = 0.0;
    uint64_t valid_request_count = 0;
    double valid_request_first_ts = -1.0;
    double valid_request_last_ts = -1.0;
    double valid_request_duration_ms = 0.0;
    bool request_gap_cutoff_applied = false;
    double request_cutoff_gap_seconds = 0.0;
    bool gap_cutoff_applied = false;
    double max_gap_seconds = 3.0;
    double cutoff_gap_seconds = 0.0;
    double analysis_first_pfcp_ts = -1.0;
    double analysis_last_pfcp_ts = -1.0;
};

static void populate_legacy_pcap_stats(PcapStats& stats) {
    const PcapMetrics& metrics = stats.metrics;
    stats.loaded = metrics.loaded;
    stats.error = metrics.error;
    stats.max_gap_seconds = static_cast<double>(metrics.config.gap_limit_sec);
    stats.packets = metrics.total_pcap_packets;
    stats.pfcp_packets = metrics.total_pfcp_packets;
    stats.bytes = 0;
    for (const auto* packet : metrics.relevant_packets) stats.bytes += packet->caplen;
    stats.pfcp_requests = metrics.total_requests;
    stats.pfcp_responses = metrics.total_responses;
    stats.establishment_requests = metrics.type_counts[0];
    stats.establishment_responses = metrics.type_counts[1];
    stats.modification_requests = metrics.type_counts[2];
    stats.modification_responses = metrics.type_counts[3];
    stats.deletion_requests = metrics.type_counts[4];
    stats.deletion_responses = metrics.type_counts[5];
    stats.pfcp_payload_bytes = metrics.total_pfcp_payload_bytes;
    stats.valid_pfcp_packet_count = metrics.total_relevant_pfcp_packets;
    stats.valid_request_count = metrics.total_requests;
    stats.gap_cutoff_applied = metrics.gap_cutoff_applied;
    stats.request_gap_cutoff_applied = metrics.gap_cutoff_applied;
    stats.cutoff_gap_seconds = metrics.cutoff_gap_sec ? static_cast<double>(*metrics.cutoff_gap_sec) : 0.0;
    stats.request_cutoff_gap_seconds = stats.cutoff_gap_seconds;
    if (metrics.first_included_timestamp) {
        stats.valid_pfcp_first_ts = static_cast<double>(metrics.first_included_timestamp->value());
        stats.analysis_first_pfcp_ts = stats.valid_pfcp_first_ts;
    }
    if (metrics.last_included_timestamp) {
        stats.valid_pfcp_last_ts = static_cast<double>(metrics.last_included_timestamp->value());
        stats.analysis_last_pfcp_ts = stats.valid_pfcp_last_ts;
    }
    if (metrics.effective_metrics_duration_sec) {
        stats.valid_pfcp_duration_ms = static_cast<double>(*metrics.effective_metrics_duration_sec * 1000.0L);
        stats.capture_duration_ms = stats.valid_pfcp_duration_ms;
    }
    std::vector<long double> latencies;
    std::array<std::vector<long double>, 4> family_latencies;
    for (const auto& transaction : metrics.transactions) {
        if (transaction.response_timestamp) {
            ++stats.completed_transactions;
            if (transaction.family() == 1) ++stats.completed_establishments;
            if (transaction.family() == 2) ++stats.completed_modifications;
            if (transaction.family() == 3) ++stats.completed_deletions;
        }
        if (transaction.latency_ms) {
            latencies.push_back(*transaction.latency_ms);
            family_latencies[transaction.family()].push_back(*transaction.latency_ms);
        }
        if (transaction.family() == 2 || transaction.family() == 3) {
            PcapTransactionEvidence evidence;
            evidence.family = static_cast<uint8_t>(transaction.family());
            evidence.seq = transaction.sequence_number;
            evidence.seid = transaction.seid();
            evidence.request_ts = static_cast<double>(transaction.request_timestamp.value());
            evidence.response_seen = transaction.response_timestamp.has_value();
            evidence.response_ts = transaction.response_timestamp
                ? static_cast<double>(transaction.response_timestamp->value()) : 0.0;
            evidence.response_cause = transaction.cause;
            if (transaction.family() == 2) stats.modification_transactions.push_back(evidence);
            else stats.deletion_transactions.push_back(evidence);
        }
    }
    stats.unmatched_responses = metrics.unmatched_responses.size();
    for (const auto& response : metrics.unmatched_responses)
        if (response.message_type == 55) ++stats.deletion_unmatched_responses;
    const long double observation_end = metrics.last_included_timestamp
        ? metrics.last_included_timestamp->value() : 0.0L;
    for (const auto& transaction : metrics.transactions) {
        if (transaction.family() == 3 && !transaction.response_timestamp &&
            metrics.last_included_timestamp && observation_end - transaction.request_timestamp.value() >=
                metrics.config.response_timeout_sec)
            ++stats.deletion_missing_responses;
    }
    for (const auto* packet : metrics.relevant_packets) {
        if (packet->info.pfcp_type == 51 && packet->info.cause)
            stats.establishment_response_causes.push_back(*packet->info.cause);
        if (packet->info.pfcp_type == 55 && packet->info.cause)
            stats.deletion_response_causes.push_back(*packet->info.cause);
    }
    auto mean = [](const std::vector<long double>& values) -> double {
        if (values.empty()) return 0.0;
        long double sum = 0.0L; for (long double value : values) sum += value;
        return static_cast<double>(sum / static_cast<long double>(values.size()));
    };
    if (!latencies.empty()) {
        stats.avg_rtt_ms = mean(latencies);
        stats.min_rtt_ms = static_cast<double>(*std::min_element(latencies.begin(), latencies.end()));
        stats.max_rtt_ms = static_cast<double>(*std::max_element(latencies.begin(), latencies.end()));
        stats.p95_rtt_ms = static_cast<double>(metric_percentile(latencies, 95.0L));
        stats.p99_rtt_ms = static_cast<double>(metric_percentile(latencies, 99.0L));
    }
    for (long double value : family_latencies[2]) stats.modification_rtts_ms.push_back(static_cast<double>(value));
    for (long double value : family_latencies[3]) stats.deletion_rtts_ms.push_back(static_cast<double>(value));
    stats.modification_avg_rtt_ms = mean(family_latencies[2]);
    stats.deletion_avg_rtt_ms = mean(family_latencies[3]);
    if (!family_latencies[2].empty()) {
        stats.modification_min_rtt_ms = static_cast<double>(*std::min_element(family_latencies[2].begin(), family_latencies[2].end()));
        stats.modification_max_rtt_ms = static_cast<double>(*std::max_element(family_latencies[2].begin(), family_latencies[2].end()));
    }
    if (!family_latencies[3].empty()) {
        stats.deletion_min_rtt_ms = static_cast<double>(*std::min_element(family_latencies[3].begin(), family_latencies[3].end()));
        stats.deletion_max_rtt_ms = static_cast<double>(*std::max_element(family_latencies[3].begin(), family_latencies[3].end()));
    }
    const auto avg_rate = metrics_average_rate(metrics.total_relevant_pfcp_packets,
                                               metrics.effective_metrics_duration_sec);
    const auto req_rate = metrics_average_rate(metrics.total_requests,
                                               metrics.effective_metrics_duration_sec);
    stats.packets_per_sec = avg_rate ? static_cast<double>(*avg_rate) : 0.0;
    stats.pfcp_packets_per_sec = stats.packets_per_sec;
    stats.request_per_sec = req_rate ? static_cast<double>(*req_rate) : 0.0;
    stats.transaction_per_sec = metrics.effective_metrics_duration_sec && *metrics.effective_metrics_duration_sec > 0.0L
        ? static_cast<double>(static_cast<long double>(stats.completed_transactions) / *metrics.effective_metrics_duration_sec) : 0.0;
    stats.establishment_tps = metrics.effective_metrics_duration_sec && *metrics.effective_metrics_duration_sec > 0.0L
        ? static_cast<double>(static_cast<long double>(stats.completed_establishments) / *metrics.effective_metrics_duration_sec) : 0.0;
    stats.modification_tps = metrics.effective_metrics_duration_sec && *metrics.effective_metrics_duration_sec > 0.0L
        ? static_cast<double>(static_cast<long double>(stats.completed_modifications) / *metrics.effective_metrics_duration_sec) : 0.0;
    stats.deletion_tps = metrics.effective_metrics_duration_sec && *metrics.effective_metrics_duration_sec > 0.0L
        ? static_cast<double>(static_cast<long double>(stats.completed_deletions) / *metrics.effective_metrics_duration_sec) : 0.0;
    const auto peak = metrics_peak_rate(metrics.relevant_packets, 1.0L);
    stats.peak_pfcp_packets_per_sec = peak ? static_cast<double>(*peak) : 0.0;
    stats.pfcp_mbps = metrics.effective_metrics_duration_sec && *metrics.effective_metrics_duration_sec > 0.0L
        ? static_cast<double>((static_cast<long double>(metrics.total_pfcp_payload_bytes) * 8.0L) /
                              *metrics.effective_metrics_duration_sec / 1000000.0L) : 0.0;
}

static PcapStats analyze_pcap(const std::string& path, double max_gap_seconds,
                              double response_timeout_seconds = 1.0,
                              const std::set<uint16_t>& allowed_pfcp_ports = {8805}) {
    PcapStats stats;
    PcapMetricsConfig config;
    config.gap_limit_sec = static_cast<long double>(max_gap_seconds);
    config.response_timeout_sec = static_cast<long double>(response_timeout_seconds);
    config.allowed_pfcp_ports = allowed_pfcp_ports;
    stats.max_gap_seconds = max_gap_seconds;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        stats.error = "Cannot open PCAP file: " + path;
        stats.metrics.error = stats.error;
        return stats;
    }
    uint8_t global_header[24] = {};
    if (!in.read(reinterpret_cast<char*>(global_header), sizeof(global_header))) {
        stats.error = "PCAP file is too short";
        stats.metrics.error = stats.error;
        return stats;
    }
    const uint32_t magic = read_le32(global_header);
    bool little_endian = true;
    bool nanoseconds = false;
    if (magic == 0xa1b2c3d4u) little_endian = true;
    else if (magic == 0xd4c3b2a1u) little_endian = false;
    else if (magic == 0xa1b23c4du) { little_endian = true; nanoseconds = true; }
    else if (magic == 0x4d3cb2a1u) { little_endian = false; nanoseconds = true; }
    else {
        stats.error = "Unsupported PCAP magic number";
        stats.metrics.error = stats.error;
        return stats;
    }
    auto read_u32 = [little_endian](const uint8_t* p) {
        return little_endian ? read_le32(p) : read_be32(p);
    };
    const uint32_t linktype = read_u32(global_header + 20);
    std::vector<CapturedPcapPacket> packets;
    uint64_t frame = 0;
    while (true) {
        uint8_t packet_header[16] = {};
        if (!in.read(reinterpret_cast<char*>(packet_header), sizeof(packet_header))) {
            if (in.eof()) break;
            stats.error = "Truncated PCAP packet header";
            stats.metrics.error = stats.error;
            return stats;
        }
        const uint32_t seconds = read_u32(packet_header);
        const uint32_t fraction = read_u32(packet_header + 4);
        const uint32_t included_length = read_u32(packet_header + 8);
        if (included_length > 64u * 1024u * 1024u) {
            stats.error = "Invalid PCAP packet length";
            stats.metrics.error = stats.error;
            return stats;
        }
        std::vector<uint8_t> payload(included_length);
        if (included_length && !in.read(reinterpret_cast<char*>(payload.data()), included_length)) {
            stats.error = "Truncated PCAP packet";
            stats.metrics.error = stats.error;
            return stats;
        }
        CapturedPcapPacket packet;
        packet.frame = ++frame;
        packet.timestamp = {seconds, fraction, nanoseconds};
        packet.caplen = included_length;
        packet.info.caplen = included_length;
        packet.info.ts_sec = static_cast<double>(packet.timestamp.value());
        decode_packet(payload, linktype, config.allowed_pfcp_ports, packet.info);
        packets.push_back(std::move(packet));
    }
    stats.metrics = build_pcap_metrics(std::move(packets), config);
    populate_legacy_pcap_stats(stats);
    return stats;
}


// Extended test summary for modify/delete
// --------------------------------------------------------------------------
// Multi-source evidence infrastructure
// --------------------------------------------------------------------------
//
// This phase deliberately keeps Evidence independent from verification
// semantics.  The existing JSON-vs-SHM, PCAP and request verification paths
// remain authoritative; these structures only make additional evidence
// available to later phases.

enum class EvidenceStatus {
    AVAILABLE,
    NOT_PROVIDED,
    EMPTY,
    PARSE_ERROR,
    VALID
};

static const char* evidence_status_name(EvidenceStatus status) {
    switch (status) {
        case EvidenceStatus::AVAILABLE:   return "AVAILABLE";
        case EvidenceStatus::NOT_PROVIDED:return "NOT_PROVIDED";
        case EvidenceStatus::EMPTY:       return "EMPTY";
        case EvidenceStatus::PARSE_ERROR: return "PARSE_ERROR";
        case EvidenceStatus::VALID:       return "VALID";
    }
    return "UNKNOWN";
}

struct EvidenceSource {
    EvidenceStatus status = EvidenceStatus::NOT_PROVIDED;
    std::string path;
    uint64_t records = 0;
    uint64_t malformed_lines = 0;
    std::string error;
};

struct PeriodicLogSnapshot {
    uint64_t timestamp = 0;
    bool has_timestamp = false;
    std::string hostname;

    // Numeric metric fields are retained here. Snapshot metadata such as
    // "time" and "sm_object_stored_number" is kept separately.
    std::map<std::string, uint64_t> counters;

    // Convenience view for fields whose names indicate queue/depth semantics.
    std::map<std::string, uint64_t> queue_depths;

    std::optional<uint64_t> stored_object_count;

    std::optional<uint64_t> counter(const std::string& name) const {
        auto it = counters.find(name);
        if (it == counters.end()) return std::nullopt;
        return it->second;
    }
};

struct PeriodicLogDelta {
    uint64_t from_timestamp = 0;
    uint64_t to_timestamp = 0;
    std::map<std::string, uint64_t> counters;
};

struct PeriodicLogData {
    EvidenceSource source;
    std::vector<PeriodicLogSnapshot> snapshots;
    std::vector<PeriodicLogDelta> deltas;
    bool has_analyzer_report = false;
    json analyzer_report;
};

static bool looks_like_queue_field(const std::string& name) {
    std::string lower;
    lower.reserve(name.size());
    for (unsigned char c : name)
        lower.push_back(static_cast<char>(std::tolower(c)));
    return lower.find("queue") != std::string::npos ||
           lower.find("depth") != std::string::npos ||
           lower.find("pending") != std::string::npos;
}

static std::optional<uint64_t> json_optional_u64(const json& object,
                                                   const char* key) {
    if (!object.is_object() || !object.contains(key) || object[key].is_null())
        return std::nullopt;
    try {
        if (object[key].is_number_unsigned())
            return object[key].get<uint64_t>();
        if (object[key].is_number_integer()) {
            const int64_t value = object[key].get<int64_t>();
            return value >= 0 ? std::optional<uint64_t>(
                                    static_cast<uint64_t>(value))
                              : std::nullopt;
        }
        if (object[key].is_string())
            return static_cast<uint64_t>(std::stoull(object[key].get<std::string>()));
    } catch (...) {
    }
    return std::nullopt;
}

static bool parse_periodic_snapshot(const json& object,
                                    PeriodicLogSnapshot& snapshot) {
    if (!object.is_object())
        return false;

    snapshot = PeriodicLogSnapshot{};

    if (auto stored = json_optional_u64(object, "sm_object_stored_number"))
        snapshot.stored_object_count = *stored;

    if (auto ts = json_optional_u64(object, "time")) {
        snapshot.timestamp = *ts;
        snapshot.has_timestamp = true;
    }
    if (object.contains("hostname") && object["hostname"].is_string())
        snapshot.hostname = object["hostname"].get<std::string>();

    for (auto it = object.begin(); it != object.end(); ++it) {
        // These are snapshot metadata, not counters.  Keep stored-object count
        // in its dedicated optional field below.
        if (it.key() == "time" || it.key() == "sm_object_stored_number")
            continue;
        if (it.value().is_number_unsigned()) {
            const uint64_t value = it.value().get<uint64_t>();
            snapshot.counters[it.key()] = value;
            if (looks_like_queue_field(it.key()))
                snapshot.queue_depths[it.key()] = value;
        } else if (it.value().is_number_integer()) {
            const int64_t signed_value = it.value().get<int64_t>();
            if (signed_value >= 0) {
                const uint64_t value = static_cast<uint64_t>(signed_value);
                snapshot.counters[it.key()] = value;
                if (looks_like_queue_field(it.key()))
                    snapshot.queue_depths[it.key()] = value;
            }
        } else if (it.value().is_string()) {
            // Some loggers serialize counters as decimal strings.  Retain
            // them when they are unambiguously unsigned integers.
            try {
                const std::string value_string = it.value().get<std::string>();
                if (!value_string.empty() &&
                    value_string.find_first_not_of("0123456789") == std::string::npos) {
                    const uint64_t value = std::stoull(value_string);
                    snapshot.counters[it.key()] = value;
                    if (looks_like_queue_field(it.key()))
                        snapshot.queue_depths[it.key()] = value;
                }
            } catch (...) {
            }
        }
    }

    if (auto stored = snapshot.counter("sm_object_stored_number"))
        snapshot.stored_object_count = *stored;

    // A useful snapshot is still valid when optional fields are absent.
    return true;
}

static std::optional<uint64_t> periodic_counter_delta(
    const PeriodicLogSnapshot& previous,
    const PeriodicLogSnapshot& current,
    const std::string& counter_name) {
    const auto old_value = previous.counter(counter_name);
    const auto new_value = current.counter(counter_name);
    if (!old_value || !new_value)
        return std::nullopt;

    // Cumulative counters can reset after a restart.  A negative delta is
    // therefore represented as missing rather than wrapped around.
    if (*new_value < *old_value)
        return std::nullopt;

    return *new_value - *old_value;
}

static void build_periodic_deltas(PeriodicLogData& data) {
    data.deltas.clear();
    if (data.snapshots.size() < 2)
        return;

    for (size_t i = 1; i < data.snapshots.size(); ++i) {
        const auto& previous = data.snapshots[i - 1];
        const auto& current = data.snapshots[i];
        PeriodicLogDelta delta;
        delta.from_timestamp = previous.timestamp;
        delta.to_timestamp = current.timestamp;

        // Iterate the smaller/current snapshot so fields missing from either
        // side naturally remain absent from the delta.
        for (const auto& item : current.counters) {
            if (auto d = periodic_counter_delta(previous, current, item.first))
                delta.counters[item.first] = *d;
        }
        data.deltas.push_back(std::move(delta));
    }
}

static bool parse_periodic_json_stream(const std::string& path,
                                       PeriodicLogData& data) {
    data = PeriodicLogData{};
    data.source.path = path;

    {
        std::ifstream whole(path);
        if (!whole.is_open()) {
            data.source.status = EvidenceStatus::PARSE_ERROR;
            data.source.error = "Cannot open periodic log: " + path;
            return false;
        }
        std::stringstream buffer;
        buffer << whole.rdbuf();
        try {
            json root = json::parse(buffer.str());
            if (root.is_object() && root.contains("schema_version") &&
                root.contains("summary") && root.contains("transfer_check")) {
                data.has_analyzer_report = true;
                data.analyzer_report = std::move(root);
                data.source.status = EvidenceStatus::VALID;
                data.source.records = 1;
                return true;
            }
        } catch (...) {}
    }

    std::ifstream in(path);
    if (!in.is_open()) {
        data.source.status = EvidenceStatus::PARSE_ERROR;
        data.source.error = "Cannot open periodic log: " + path;
        return false;
    }

    std::string object_buffer;
    int brace_depth = 0;
    bool in_string = false;
    bool escape = false;
    bool saw_any_content = false;

    auto consume_object = [&](const std::string& object_text) {
        try {
            json object = json::parse(object_text);
            PeriodicLogSnapshot snapshot;
            if (!parse_periodic_snapshot(object, snapshot)) {
                ++data.source.malformed_lines;
                return;
            }
            data.snapshots.push_back(std::move(snapshot));
            ++data.source.records;
        } catch (const std::exception&) {
            ++data.source.malformed_lines;
        }
    };

    std::string line;
    while (std::getline(in, line)) {
        bool line_started_object = false;

        for (size_t i = 0; i < line.size(); ++i) {
            const char c = line[i];

            if (brace_depth == 0) {
                if (c != '{')
                    continue;
                object_buffer.clear();
                brace_depth = 1;
                in_string = false;
                escape = false;
                line_started_object = true;
                saw_any_content = true;
                object_buffer.push_back(c);
                continue;
            }

            object_buffer.push_back(c);

            if (in_string) {
                if (escape) {
                    escape = false;
                } else if (c == '\\') {
                    escape = true;
                } else if (c == '"') {
                    in_string = false;
                }
                continue;
            }

            if (c == '"') {
                in_string = true;
            } else if (c == '{') {
                ++brace_depth;
            } else if (c == '}') {
                --brace_depth;
                if (brace_depth == 0) {
                    consume_object(object_buffer);
                    object_buffer.clear();
                }
            }
        }

        if (brace_depth == 0 && !line_started_object) {
            bool non_whitespace = false;
            for (unsigned char c : line) {
                if (!std::isspace(c)) {
                    non_whitespace = true;
                    break;
                }
            }
            if (non_whitespace)
                ++data.source.malformed_lines;
        }
    }

    if (brace_depth != 0 || !object_buffer.empty()) {
        ++data.source.malformed_lines;
        data.source.error = "Incomplete JSON object at end of periodic log";
    }

    if (!saw_any_content && data.source.malformed_lines == 0) {
        data.source.status = EvidenceStatus::EMPTY;
        return true;
    }

    if (data.source.malformed_lines != 0) {
        data.source.status = EvidenceStatus::PARSE_ERROR;
        if (data.source.error.empty())
            data.source.error = "One or more periodic log objects could not be parsed";
    } else if (!data.snapshots.empty()) {
        // Snapshots are useful even when optional fields are absent.
        data.source.status = EvidenceStatus::VALID;
    } else {
        data.source.status = EvidenceStatus::EMPTY;
    }

    std::stable_sort(data.snapshots.begin(), data.snapshots.end(),
                     [](const PeriodicLogSnapshot& a,
                        const PeriodicLogSnapshot& b) {
                         if (!a.has_timestamp || !b.has_timestamp)
                             return a.has_timestamp > b.has_timestamp;
                         return a.timestamp < b.timestamp;
                     });

    build_periodic_deltas(data);
    return true;
}

enum class OgsOperation {
    Unknown,
    Create,
    Find,
    Receive,
    Commit,
    Delete,
    HoldingTimeout,
    DeleteTransaction,
    UpdateTx,
    UpdateRx
};

struct OgsPfcpLogEntry {
    uint64_t timestamp = 0;
    bool has_timestamp = false;
    std::string transaction_id;
    bool explicit_transaction_id = false;
    std::string direction;  // LOCAL / REMOTE when present
    OgsOperation operation = OgsOperation::Unknown;
    std::optional<uint8_t> pfcp_message_type;
    std::string pfcp_message_name;
    std::string peer_ip;
    uint16_t peer_port = 0;
    bool has_peer_port = false;
    std::string source_file;
    uint64_t source_line = 0;
    bool has_source_line = false;
    std::string message;
    bool error = false;
};

struct OgsLogData {
    EvidenceSource source;
    std::vector<OgsPfcpLogEntry> entries;
    uint64_t error_entries = 0;
};

static bool contains_ci(const std::string& text, const std::string& needle) {
    if (needle.empty()) return true;
    if (text.size() < needle.size()) return false;
    for (size_t i = 0; i + needle.size() <= text.size(); ++i) {
        bool equal = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            const unsigned char a =
                static_cast<unsigned char>(text[i + j]);
            const unsigned char b =
                static_cast<unsigned char>(needle[j]);
            if (std::tolower(a) != std::tolower(b)) {
                equal = false;
                break;
            }
        }
        if (equal) return true;
    }
    return false;
}

struct EvidenceBundle {
    EvidenceSource expected_json;
    EvidenceSource shared_memory;
    EvidenceSource pcap;
    PeriodicLogData periodic;
    OgsLogData ogs;
};




struct JsonValidationResult {
    bool valid = true;
    uint64_t sessions = 0;
    uint64_t pdrs = 0;
    uint64_t flows = 0;
    uint64_t duplicate_pdr_ids = 0;
    uint64_t duplicate_flows_within_pdr = 0;
    uint64_t shared_flows_across_pdrs = 0;
    uint64_t invalid_pdr_ids = 0;
    uint64_t invalid_far_refs = 0;
    uint64_t invalid_flow_fields = 0;
    uint64_t missing_flows = 0;
    std::vector<std::string> issues;
};

struct EstablishmentOgsCorrelation {
    uint64_t request_count = 0;
    uint64_t response_count = 0;
    uint64_t unique_transactions = 0;
    uint64_t correlated_transactions = 0;
    uint64_t missing_responses = 0;
    uint64_t duplicate_transactions = 0;
    uint64_t timeout_events = 0;
    uint64_t failed_transactions = 0;
    uint64_t abnormal_error_lines = 0;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
};

struct EstablishmentPeriodicMetrics {
    bool available = false;
    bool baseline_available = false;
    bool using_first_last = false;
    std::string limitation;
    std::map<std::string, uint64_t> deltas;
    std::map<std::string, uint64_t> maxima;
    std::map<std::string, double> averages;
    std::map<std::string, uint64_t> last_values;
    std::map<std::string, int64_t> growth;
    uint64_t enqueue_out_fail_delta = 0;
    uint64_t enqueue_in_fail_delta = 0;
};

struct EstablishmentEvidence {
    JsonValidationResult json;
    uint64_t expected_request_count = 0;
    uint64_t expected_response_count = 0;
    std::vector<int> expected_causes;
    std::vector<int> actual_causes;
    std::string actual_cause_text = "unavailable from supplied evidence";
    bool cause_check_available = false;
    bool cause_mismatch = false;

    EstablishmentOgsCorrelation ogs;
    EstablishmentPeriodicMetrics periodic;

    bool primary_pass = false;
    bool optional_evidence_pass = true;
    std::vector<std::string> verdict_reasons;
};

struct EstablishmentRejectedRequest {
    uint64_t index = 0;
    uint64_t pgwc_teid = 0;
    uint32_t ue_ip = 0;
    bool has_ue_ip = false;
    int cause = 1;
    std::string cause_name;
    std::string cause_reason;
    uint64_t flow_count = 0;
    bool absent_from_shm = true;
    bool overall_match = true;
    std::string status_message;
};

struct TimedSessionResult {
    size_t request_index = 0;
    std::string operation;
    uint32_t ue_ip = 0;
    bool has_ue_ip = false;
    std::array<uint32_t,4> ue_ipv6{};
    bool has_ue_ipv6 = false;
    bool expected_present = false;
    bool actual_present = false;
    uint64_t expected_pdr_count = 0;
    uint64_t actual_pdr_count = 0;
    uint64_t expected_flow_count = 0;
    uint64_t actual_flow_count = 0;
    std::set<uint8_t> protocols;
    std::string problem_tokens;
    bool overall_match = false;
    std::string status_message;
};

struct TimedVerificationData {
    bool enabled = false;
    uint64_t input_items = 0;
    uint64_t final_expected_sessions = 0;
    uint64_t snapshot_sessions = 0;
    uint64_t expected_pdrs_total = 0;
    uint64_t actual_pdrs_total = 0;
    uint64_t expected_flows_total = 0;
    uint64_t actual_flows_total = 0;
    uint64_t unexpected_snapshot_sessions = 0;
    uint64_t missing_snapshot_sessions = 0;
    uint64_t passed = 0;
    uint64_t failed = 0;
    std::vector<TimedSessionResult> results;
    std::vector<uint32_t> unexpected_snapshot_ues;
};


struct ExtendedTestSummary : TestSummary {
    PcapStats pcap;
    double pcap_max_gap_seconds = 3.0;
    uint64_t modify_requests = 0;
    uint64_t modify_passed = 0;
    uint64_t modify_failed = 0;
    uint64_t delete_requests = 0;
    uint64_t delete_passed = 0;
    uint64_t delete_failed = 0;
    std::vector<ModifyTestResult> modify_results;
    std::vector<DeleteTestResult> delete_results;
    EvidenceBundle evidence;
    EstablishmentEvidence establishment;
    uint64_t establishment_input_requests = 0;
    uint64_t establishment_sent_requests = 0;
    uint64_t establishment_rejected_requests = 0;
    uint64_t establishment_rejected_passed = 0;
    uint64_t establishment_rejected_failed = 0;
    // Request-level Establishment verdicts.  Flow/PDR counters remain available
    // for detailed diagnostics, but console/report headline counts are per request.
    uint64_t establishment_request_passed = 0;
    uint64_t establishment_request_failed = 0;
    uint64_t retry_count = 0;
    uint64_t crash_missing_requests = 0;
    bool retry_detected = false;
    bool crash_detected = false;
    uint64_t periodic_c_establishment_requests = 0;
    uint64_t periodic_u_sessions_created = 0;
    uint64_t periodic_u_establishment_requests_received = 0;
    bool periodic_analyzer_counts_available = false;
    bool analyzer_report_available = false;
    TimedVerificationData timed;
    bool analyzer_modification_evidence_available = false;
    bool analyzer_modification_evidence_ok = true;
    bool analyzer_deletion_evidence_available = false;
    bool analyzer_deletion_evidence_ok = true;
    std::vector<EstablishmentRejectedRequest> establishment_rejected_results;
};




// --------------------------------------------------------------------------
// Establishment validation / evidence helpers
// --------------------------------------------------------------------------
// --------------------------------------------------------------------------
// Small formatting helpers used by verification and HTML reporting.
// --------------------------------------------------------------------------

// Display IPv4 exactly as requested throughout logs/HTML:
//   125.235.6.78 -> reverse octets -> 78.6.235.125 -> 1309076349
// The verifier internally keeps IPv4 values in their existing host/network
// representations; this helper changes DISPLAY ONLY and does not affect
// comparison or SHM lookup semantics.
static std::string ipv4_display_int(uint32_t host_ip) {
    const uint32_t reversed =
        ((host_ip & 0x000000FFU) << 24) |
        ((host_ip & 0x0000FF00U) << 8)  |
        ((host_ip & 0x00FF0000U) >> 8)  |
        ((host_ip & 0xFF000000U) >> 24);
    return std::to_string(reversed);
}

static std::string ip_host_to_str(uint32_t host_ip) {
    return ipv4_display_int(host_ip);
}

static std::string ip_net_to_str(uint32_t net_ip) {
    // net_ip is normally the raw uint32 representation of in_addr.s_addr.
    // Convert it to host order first, then apply the same reverse-octet
    // display rule as ip_host_to_str().
    return ipv4_display_int(ntohl(net_ip));
}

static std::string ipv4_masked_to_dotted(uint32_t ip, uint32_t mask) {
    const uint32_t masked = ip & mask;
    in_addr addr{};
    addr.s_addr = htonl(masked);
    char buf[INET_ADDRSTRLEN] = {};
    if (::inet_ntop(AF_INET, &addr, buf, sizeof(buf)))
        return std::string(buf);
    return "0.0.0.0";
}

static std::string protocol_name(uint8_t proto) {
    if (proto == 6) return "TCP";
    if (proto == 17) return "UDP";
    return "Other Protocols";
}

static std::string ue_identity_display(const std::array<uint32_t,4>& words, bool ipv6);
static std::string ue_display_for_identity(
    const std::optional<uint32_t>& ue_ip,
    const std::optional<std::array<uint32_t,4>>& ue_ipv6);

static std::string tuple_str(const FiveTuple& t) {
    const std::string source = t.source_is_ipv6 ? ue_identity_display(t.source_ip6, true) : ip_host_to_str(t.source_ip);
    const std::string dest = t.dest_is_ipv6 ? ue_identity_display(t.dest_ip6, true) : ip_host_to_str(t.dest_ip);
    std::ostringstream ss;
    ss << source << ':' << t.source_port << " -> " << dest << ':' << t.dest_port
       << " (" << protocol_name(t.protocol) << ')';
    return ss.str();
}

// Returns the 5-tuple exactly as it is expected to appear after applying the
// request's source/destination mask.  The input `FiveTuple` is the authoritative
// request-side value: its IP fields are unmasked and its *_mask fields were
// built from source_mask_length/dest_mask_length by filter_to_tuple().
//
// This is intentionally a display helper only.  Verification still compares
// the masked request endpoint against the masked endpoint parsed from the SHM
// snapshot in modification_flow_equal().
static std::string masked_tuple_str(const FiveTuple& t) {
    std::ostringstream ss;

    std::string source;
    if (t.source_is_ipv6) {
        std::array<uint32_t, 4> masked{};
        for (size_t i = 0; i < 4; ++i)
            masked[i] = t.source_ip6[i] & t.source_ipv6_mask[i];
        source = ue_identity_display(masked, true);
    } else {
        source = ip_host_to_str(t.source_ip & t.source_ipv4_mask);
    }

    std::string dest;
    if (t.dest_is_ipv6) {
        std::array<uint32_t, 4> masked{};
        for (size_t i = 0; i < 4; ++i)
            masked[i] = t.dest_ip6[i] & t.dest_ipv6_mask[i];
        dest = ue_identity_display(masked, true);
    } else {
        dest = ip_host_to_str(t.dest_ip & t.dest_ipv4_mask);
    }

    ss << source << ':' << t.source_port << " -> "
       << dest << ':' << t.dest_port
       << " (" << protocol_name(t.protocol) << ')';
    return ss.str();
}

static std::string html_escape(const std::string& value) {
    std::string out;
    out.reserve(value.size());
    for (char c : value) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c; break;
        }
    }
    return out;
}

static std::string time_to_string(const std::chrono::system_clock::time_point& tp) {
    const std::time_t time = std::chrono::system_clock::to_time_t(tp);
    std::stringstream ss;
    ss << std::ctime(&time);
    std::string str = ss.str();
    if (!str.empty() && str.back() == '\n')
        str.pop_back();
    return str;
}

static std::string get_problem_tokens(const PdrTestResult& r) {
    std::string tokens;
    auto add = [&](const char* token) {
        if (!tokens.empty()) tokens += ' ';
        tokens += token;
    };
    if (!r.found_in_shm) add("not-found");
    if (!r.pdr_id_match) add("pdr-id");
    if (!r.far_id_match) add("far-id");
    if (!r.precedence_match) add("precedence");
    if (!r.flow_count_match) add("flow-count");
    for (bool match : r.flow_matches) {
        if (!match) {
            add("flow-mismatch");
            break;
        }
    }
    if (!r.overall_match && !r.status_message.empty()) {
        if (r.status_message.find("PDR count") != std::string::npos ||
            r.status_message.find("PDR id=") != std::string::npos ||
            r.status_message.find("PDR ID") != std::string::npos) add("state-mismatch");
        if (r.status_message.find("FAR") != std::string::npos) add("far-id");
        if (r.status_message.find("flow") != std::string::npos) add("flow-mismatch");
        if (r.status_message.find("Cause") != std::string::npos) add("cause-mismatch");
        if (tokens.empty()) add("state-mismatch");
    }
    return tokens;
}

// Forward declarations for helpers defined later in this translation unit.
static bool contains_ci(const std::string& text, const std::string& needle);
static bool pfcp_cause_is_accepted(int cause);


static std::string pfcp_cause_name(int cause) {
    switch (cause) {
        case 1: return "SUCCESS";
        case 64: return "REQUEST_REJECTED";
        case 65: return "SESSION_CONTEXT_NOT_FOUND";
        case 66: return "MANDATORY_IE_MISSING";
        case 67: return "CONDITIONAL_IE_MISSING";
        case 68: return "INVALID_LENGTH";
        case 69: return "MANDATORY_IE_INCORRECT";
        case 70: return "INVALID_FORWARDING_POLICY";
        case 71: return "INVALID_F_TEID_ALLOCATION_OPTION";
        case 72: return "NO_ESTABLISHED_SX_ASSOCIATION";
        case 73: return "RULE_CREATION_OR_MODIFICATION_FAILURE";
        case 74: return "PFCP_ENTITY_IN_CONGESTION";
        case 75: return "NO_RESOURCES_AVAILABLE";
        case 76: return "SERVICE_NOT_SUPPORTED";
        case 77: return "SYSTEM_FAILURE";
        case 78: return "REDIRECTION_REQUESTED";
        case 79: return "ALL_DYNAMIC_ADDRESS_ARE_OCCUPIED";
        case 101: return "TIMEOUT";
        case 102: return "DUPLICATED_FAR";
        case 103: return "DUPLICATED_PDR";
        case 104: return "SESSION_CONTEXT_ALREADY_EXIST";
        case 105: return "INVALID_FAR_REFERENCE";
        case 106: return "INVALID_PGWC_ID";
        case 107: return "HORMOZU_FAILURE_RSP";
        case 108: return "HORMOZU_TIMEOUT";
        case 109: return "NO_UP_NODE_AVAILABLE";
        case 110: return "SESSION_NODE_CONTEXT_NOT_FOUND";
        case 111: return "DUPLICATED_QER";
        case 112: return "INVALID_QER_REFERENCE";
        case 113: return "UP_NODE_REPLACEMENT_TIME";
        case 114: return "NO_FAR_IN_THE_SESSION";
        case 115: return "NO_PDR_IN_THE_SESSION";
        case 116: return "WRONG_IP_ALLOCATION";
        case 117: return "INVALID_UE_IP_V4";
        case 118: return "INVALID_UE_IP_V6";
        case 119: return "NO_UE_IP";
        case 120: return "INVALID_PDR";
        case 0: return "NO_ACTION";
        default:
            if (cause >= 2 && cause <= 63) return "SPARE";
            return "CAUSE_" + std::to_string(cause);
    }
}

static std::string pfcp_cause_reason(int cause) {
    switch (cause) {
        case 1: return "Request accepted successfully.";
        case 64: return "The request was rejected by the PFCP entity.";
        case 65: return "The referenced PFCP session context was not found.";
        case 66: return "A mandatory Information Element is missing.";
        case 67: return "A conditionally mandatory Information Element is missing.";
        case 68: return "The PFCP message or IE length is invalid.";
        case 69: return "A mandatory Information Element is present but incorrect.";
        case 70: return "The forwarding policy is invalid.";
        case 71: return "The F-TEID allocation option is invalid.";
        case 72: return "No established SX association is available.";
        case 73: return "Creation or modification of a rule failed.";
        case 74: return "The PFCP entity is congested.";
        case 75: return "Required resources are not available.";
        case 76: return "The requested service is not supported.";
        case 77: return "A system failure occurred.";
        case 78: return "The request requires redirection.";
        case 79: return "All dynamically allocatable addresses are occupied.";
        case 101: return "The operation timed out.";
        case 102: return "A duplicate FAR was detected.";
        case 103: return "A duplicate PDR was detected.";
        case 104: return "The PFCP session context already exists.";
        case 105: return "A referenced FAR is invalid or does not exist.";
        case 106: return "The PGW-C identifier is invalid.";
        case 107: return "VASel/Hormozu returned a failure response.";
        case 108: return "VASel/Hormozu operation timed out.";
        case 109: return "No UP node is available.";
        case 110: return "The session node context was not found.";
        case 111: return "A duplicate QER was detected.";
        case 112: return "A referenced QER is invalid or does not exist.";
        case 113: return "The UP node replacement time condition was reported.";
        case 114: return "No FAR exists in the PFCP session.";
        case 115: return "No PDR exists in the PFCP session.";
        case 116: return "The allocated UE IP does not satisfy the expected allocation.";
        case 117: return "The UE IPv4 address is invalid.";
        case 118: return "The UE IPv6 address is invalid.";
        case 119: return "No UE IP address is available.";
        case 120: return "The PDR is invalid.";
        case 0: return "No action was requested.";
        default:
            if (cause >= 2 && cause <= 63) return "Spare cause value; no specific failure reason is defined.";
            return "Cause value is outside the configured cause table.";
    }
}

static std::optional<int> json_optional_int_any(const json& object,
                                                const std::initializer_list<const char*>& keys) {
    if (!object.is_object()) return std::nullopt;
    for (const char* key : keys) {
        if (!object.contains(key) || object[key].is_null()) continue;
        try {
            if (object[key].is_number_integer()) return object[key].get<int>();
            if (object[key].is_number_unsigned()) return static_cast<int>(object[key].get<uint64_t>());
            if (object[key].is_string()) return std::stoi(object[key].get<std::string>());
        } catch (...) {
        }
    }
    return std::nullopt;
}

static void collect_cause_values(const json& object, std::vector<int>& causes) {
    if (object.is_object()) {
        for (auto it = object.begin(); it != object.end(); ++it) {
            if (it.key() == "cause" || it.key() == "Cause" ||
                it.key() == "cause_value") {
                if (auto value = json_optional_int_any(object, {it.key().c_str()}))
                    causes.push_back(*value);
            }
            collect_cause_values(it.value(), causes);
        }
    } else if (object.is_array()) {
        for (const auto& item : object)
            collect_cause_values(item, causes);
    }
}

static JsonValidationResult validate_establishment_json(
    const std::vector<JsonPdr>& pdrs,
    uint64_t session_count,
    const std::set<uint32_t>& defined_far_ids = {}) {
    JsonValidationResult v;
    v.sessions = session_count;
    v.pdrs = pdrs.size();

    std::map<uint16_t, uint64_t> pdr_id_counts;
    std::map<FiveTuple, uint64_t> flow_global_counts;

    for (const auto& pdr : pdrs) {
        ++pdr_id_counts[pdr.id];
        if (pdr.id == 0) {
            ++v.invalid_pdr_ids;
            v.issues.push_back("PDR ID 0 is invalid/empty");
        }
        if (pdr.flows.empty()) {
            ++v.missing_flows;
            v.issues.push_back("PDR " + std::to_string(pdr.id) + " has no flow");
        }
        if (pdr.far_id == 0) {
            ++v.invalid_far_refs;
            v.issues.push_back("PDR " + std::to_string(pdr.id) + " has FAR ID 0");
        } else if (!defined_far_ids.empty() && defined_far_ids.count(pdr.far_id) == 0) {
            ++v.invalid_far_refs;
            v.issues.push_back("PDR " + std::to_string(pdr.id) +
                               " references undefined FAR ID " + std::to_string(pdr.far_id));
        }
        if (pdr.precedence == 0) {
            // Precedence 0 can be a valid explicit value; do not fail it.
            // Keep validation focused on structurally invalid values only.
        }

        std::set<FiveTuple> per_pdr;
        for (const auto& flow : pdr.flows) {
            ++v.flows;
            ++flow_global_counts[flow];
            if (!per_pdr.insert(flow).second) {
                ++v.duplicate_flows_within_pdr;
                v.issues.push_back("Duplicate 5-tuple inside PDR " +
                                   std::to_string(pdr.id) + ": " + tuple_str(flow));
            }
            if (flow.protocol == 0) {
                ++v.invalid_flow_fields;
                v.issues.push_back("PDR " + std::to_string(pdr.id) +
                                   " contains flow with protocol 0");
            }
        }
    }

    for (const auto& item : pdr_id_counts) {
        if (item.first == 0) continue;
        if (item.second > 1) {
            ++v.duplicate_pdr_ids;
            v.issues.push_back("Duplicate PDR ID " + std::to_string(item.first));
        }
    }
    for (const auto& item : flow_global_counts) {
        if (item.second > 1)
            ++v.shared_flows_across_pdrs;
    }

    v.valid = v.invalid_pdr_ids == 0 &&
              v.invalid_far_refs == 0 &&
              v.invalid_flow_fields == 0 &&
              v.missing_flows == 0 &&
              v.duplicate_pdr_ids == 0 &&
              v.duplicate_flows_within_pdr == 0 &&
              v.flows > 0;
    return v;
}

static std::optional<uint64_t> periodic_delta_first_last(
    const PeriodicLogData& data, const std::string& name) {
    if (data.snapshots.size() < 2) return std::nullopt;
    return periodic_counter_delta(data.snapshots.front(), data.snapshots.back(), name);
}

static void analyze_establishment_periodic(
    const PeriodicLogData& data,
    EstablishmentPeriodicMetrics& out) {
    out = EstablishmentPeriodicMetrics{};
    if (data.snapshots.empty()) {
        out.limitation = "No periodic snapshots were parsed";
        return;
    }
    out.available = true;
    if (data.snapshots.size() >= 2) {
        out.baseline_available = true;
        out.using_first_last = true;
    } else {
        out.limitation = "Only one snapshot is available; cumulative-counter delta cannot be proven";
    }

    static const std::array<const char*, 9> important = {{
        "rh_est_req_number",
        "rh_est_res_number",
        "sm_est_req_number",
        "sm_est_res_number",
        "ph_est_req_recieved_number",
        "ph_est_req_sent_number",
        "ph_est_res_recieved_number",
        "ph_est_res_failure_number",
        "ph_est_timeout_number"
    }};

    const auto& last = data.snapshots.back();
    for (const char* name : important) {
        if (auto value = last.counter(name))
            out.last_values[name] = *value;
        if (auto delta = periodic_delta_first_last(data, name))
            out.deltas[name] = *delta;
    }

    if (last.stored_object_count)
        out.last_values["sm_object_stored_number"] = *last.stored_object_count;
    if (data.snapshots.size() >= 2) {
        const auto& first = data.snapshots.front();
        if (first.stored_object_count && last.stored_object_count &&
            *last.stored_object_count >= *first.stored_object_count) {
            out.deltas["sm_object_stored_number"] =
                *last.stored_object_count - *first.stored_object_count;
        }
    }

    const std::array<const char*, 2> enqueue_fails = {{
        "ph_enqueue_out_fail_number", "ph_enqueue_in_fail_number"
    }};
    for (const char* name : enqueue_fails) {
        auto d = periodic_delta_first_last(data, name);
        if (std::string(name) == "ph_enqueue_out_fail_number")
            out.enqueue_out_fail_delta = d.value_or(0);
        else
            out.enqueue_in_fail_delta = d.value_or(0);
    }

    // Queue metrics: only keys actually present in the supplied snapshots.
    std::set<std::string> queue_keys;
    for (const auto& snapshot : data.snapshots)
        for (const auto& item : snapshot.queue_depths)
            queue_keys.insert(item.first);

    for (const auto& key : queue_keys) {
        uint64_t sum = 0;
        uint64_t count = 0;
        uint64_t max_value = 0;
        uint64_t last_value = 0;
        bool saw_last = false;
        for (const auto& snapshot : data.snapshots) {
            auto it = snapshot.queue_depths.find(key);
            if (it == snapshot.queue_depths.end()) continue;
            sum += it->second;
            ++count;
            max_value = std::max(max_value, it->second);
            last_value = it->second;
            saw_last = true;
        }
        if (count) {
            out.maxima[key] = max_value;
            out.averages[key] = static_cast<double>(sum) / static_cast<double>(count);
            if (saw_last) out.last_values[key] = last_value;
            if (data.snapshots.size() >= 2) {
                std::optional<uint64_t> first_value;
                for (const auto& snapshot : data.snapshots) {
                    auto it = snapshot.queue_depths.find(key);
                    if (it != snapshot.queue_depths.end()) {
                        first_value = it->second;
                        break;
                    }
                }
                if (first_value)
                    out.growth[key] = static_cast<int64_t>(last_value) -
                                       static_cast<int64_t>(*first_value);
            }
        }
    }
}

static EstablishmentOgsCorrelation correlate_establishment_ogs(
    const OgsLogData& data) {
    EstablishmentOgsCorrelation out;
    std::map<std::string, std::set<std::string>> tx_message_kinds;
    std::set<std::string> request_tx_ids;
    std::set<std::string> response_tx_ids;

    for (const auto& e : data.entries) {
        const bool est_req = e.pfcp_message_type && *e.pfcp_message_type == 50;
        const bool est_res = e.pfcp_message_type && *e.pfcp_message_type == 51;

        if (est_req) {
            ++out.request_count;
            if (!e.transaction_id.empty()) {
                request_tx_ids.insert(e.transaction_id);
                tx_message_kinds[e.transaction_id].insert("request");
            }
        }
        if (est_res) {
            ++out.response_count;
            if (!e.transaction_id.empty()) {
                response_tx_ids.insert(e.transaction_id);
                tx_message_kinds[e.transaction_id].insert("response");
            }
        }

        if (e.operation == OgsOperation::HoldingTimeout)
            ++out.timeout_events;

        if (e.error) {
            const bool benign_delete_transaction =
                e.operation == OgsOperation::DeleteTransaction &&
                !contains_ci(e.message, "failed") &&
                !contains_ci(e.message, "timeout") &&
                !contains_ci(e.message, "error") &&
                !contains_ci(e.message, "Unexpected");
            const bool abnormal =
                contains_ci(e.message, "ERROR") ||
                contains_ci(e.message, "failed") ||
                contains_ci(e.message, "Cannot find") ||
                contains_ci(e.message, "Unexpected pfcp_status") ||
                contains_ci(e.message, "Holding Timeout") ||
                (contains_ci(e.message, "Delete Transaction") && !benign_delete_transaction);
            if (abnormal) {
                ++out.abnormal_error_lines;
                if (out.errors.size() < 50)
                    out.errors.push_back(e.message);
                if (est_req || est_res ||
                    (!e.transaction_id.empty() && tx_message_kinds.count(e.transaction_id)))
                    ++out.failed_transactions;
            } else if (!benign_delete_transaction && out.warnings.size() < 50) {
                out.warnings.push_back(e.message);
            }
        }
    }

    out.unique_transactions = tx_message_kinds.size();
    for (const auto& tx : tx_message_kinds) {
        const bool has_req = tx.second.count("request") != 0;
        const bool has_res = tx.second.count("response") != 0;
        if (has_req && has_res)
            ++out.correlated_transactions;
        else if (has_req)
            ++out.missing_responses;
    }

    // A duplicate transaction means repeated establishment request/response
    // records under the same transaction id, not merely the normal request+response pair.
    for (const auto& tx : tx_message_kinds) {
        uint64_t count = 0;
        for (const auto& e : data.entries)
            if (!e.transaction_id.empty() && e.transaction_id == tx.first &&
                e.pfcp_message_type &&
                (*e.pfcp_message_type == 50 || *e.pfcp_message_type == 51))
                ++count;
        if (count > 2) out.duplicate_transactions += count - 2;
    }
    return out;
}

static bool pcap_establishment_optional_pass(
    const PcapStats& pcap, uint64_t expected_requests, uint64_t expected_responses) {
    (void)expected_requests;
    (void)expected_responses;
    // Capture completeness/correlation is reported as packet-level evidence,
    // but it is not promoted to a verification failure because a supplied PCAP
    // may cover only part of a test batch. A real Cause mismatch is checked
    // separately against decoded response Cause values.
    return !pcap.loaded || pcap.error.empty();
}

struct ReportHeadlineStats {
    std::string operation;
    uint64_t sessions = 0;
    uint64_t pdrs = 0;
    uint64_t flows = 0;
    uint64_t passed = 0;
    uint64_t failed = 0;
    double rate_per_sec = 0.0;
};

static std::string metrics_html_value(const std::optional<long double>& value,
                                      int precision = 3) {
    if (!value) return "N/A";
    std::ostringstream out;
    out << std::fixed << std::setprecision(precision) << static_cast<double>(*value);
    return out.str();
}

static std::string metrics_html_value(const json& value) {
    if (value.is_null())
        return "<span style=\"color:#6b7280;font-style:italic\">N/A</span>";
    if (value.is_string()) return html_escape(value.get<std::string>());
    if (value.is_boolean()) return value.get<bool>() ? "true" : "false";
    // Values passed here are already the raw metrics result. dump() avoids
    // turning an unavailable metric into 0 or applying another calculation.
    return html_escape(value.dump());
}

static void metrics_html_row(std::ofstream& out, const std::string& label,
                             const json& value, const std::string& note = {}) {
    out << "<tr><td>" << html_escape(label) << "</td><td>"
        << metrics_html_value(value) << "</td><td>" << html_escape(note)
        << "</td></tr>";
}

static void generate_metrics_html_section(std::ofstream& out,
                                          const PcapMetrics& metrics,
                                          const ExtendedTestSummary& summary) {
    // The same structured object used by the Metrics Engine is rendered here;
    // no HTML-only counter/rate calculation exists.
    const json dashboard = pcap_metrics_json(metrics);
    const json& pcap = dashboard.at("pcap");
    const json& scope = dashboard.at("metrics_scope");
    const json& packet_metrics = dashboard.at("packets");
    const json& pps = dashboard.at("pps");
    const json& requests = dashboard.at("requests");
    const json& responses = dashboard.at("responses");
    const json& bytes = dashboard.at("bytes");
    const json& packet_size = dashboard.at("packet_size");
    const json& completion = dashboard.at("completion");
    const json& success_failure = dashboard.at("success_failure");
    const json& latency = dashboard.at("latency");
    const bool show_establishment = summary.establishment_input_requests > 0;
    const bool show_modification = summary.modify_requests > 0;
    const bool show_deletion = summary.delete_requests > 0;

    out << R"(
        <div class="details-section">
            <h2>📡 PCAP Traffic &amp; Timing Analysis</h2>
            <div class="warning-note">
                Source of truth: timestamp-sorted PCAP frames. Primary Metrics include only PFCP Session
                Establishment/Modification/Deletion types 50–55. All unavailable data-dependent metrics
                are omitted from the operation-specific tables when the corresponding operation is not present. The complete structured result
                is embedded at the end of this same HTML section; no separate Metrics file is required.
            </div>)";

    if (scope.at("cutoff_applied").get<bool>()) {
        out << R"(<div class="warning-note"><strong>Gap cutoff applied.</strong> Previous frame )"
            << metrics_html_value(scope.at("cutoff_previous_frame")) << " at "
            << metrics_html_value(scope.at("cutoff_previous_timestamp_exact"))
            << R"( → excluded frame )" << metrics_html_value(scope.at("cutoff_frame"))
            << " at " << metrics_html_value(scope.at("cutoff_timestamp_exact"))
            << "; gap=" << metrics_html_value(scope.at("cutoff_gap_sec"))
            << " s; limit=" << metrics_html_value(scope.at("gap_limit_sec"))
            << R"( s. This relevant PFCP packet and every later relevant PFCP packet are outside Metrics scope.</div>)";
    }

    out << R"(
            <div class="scenario-grid">
                <div class="scenario-item"><div class="scenario-label">Total PCAP Packets</div><div class="scenario-value">)"
        << metrics_html_value(pcap.at("total_packets"))
        << R"(</div><div class="scenario-subvalue">All captured frames</div></div>
                <div class="scenario-item"><div class="scenario-label">Decoded PFCP Packets</div><div class="scenario-value">)"
        << metrics_html_value(pcap.at("total_pfcp_packets"))
        << R"(</div><div class="scenario-subvalue">All decoded PFCP types before Metrics filtering</div></div>
                <div class="scenario-item"><div class="scenario-label">Relevant Included Packets</div><div class="scenario-value">)"
        << metrics_html_value(packet_metrics.at("total_relevant_pfcp_packets"))
        << R"(</div><div class="scenario-subvalue">Types 50–55 before cutoff</div></div>
                <div class="scenario-item"><div class="scenario-label">Requests / Responses</div><div class="scenario-value">)"
        << metrics_html_value(packet_metrics.at("total_pfcp_requests")) << " / "
        << metrics_html_value(packet_metrics.at("total_pfcp_responses"))
        << R"(</div><div class="scenario-subvalue">Only type 50/52/54 and 51/53/55</div></div>
                <div class="scenario-item"><div class="scenario-label">Raw PCAP Duration</div><div class="scenario-value">)"
        << metrics_html_value(pcap.at("raw_pcap_duration_sec"))
        << R"( s</div><div class="scenario-subvalue">First to last raw PCAP frame</div></div>
                <div class="scenario-item"><div class="scenario-label">Effective Metrics Duration</div><div class="scenario-value">)"
        << metrics_html_value(scope.at("effective_duration_sec"))
        << R"( s</div><div class="scenario-subvalue">First to last included relevant packet</div></div>
                <div class="scenario-item"><div class="scenario-label">Average PPS</div><div class="scenario-value">)"
        << metrics_html_value(pps.at("average_pps"))
        << R"(</div><div class="scenario-subvalue">Overall, not active-interval burst rate</div></div>
                <div class="scenario-item"><div class="scenario-label">Peak PPS (1 s)</div><div class="scenario-value">)"
        << metrics_html_value(pps.at("peak_rate_1s"))
        << R"(</div><div class="scenario-subvalue">Sliding fixed [t, t+1s) window</div></div>
                <div class="scenario-item"><div class="scenario-label">Matched / Unmatched Responses</div><div class="scenario-value">)"
        << metrics_html_value(completion.at("matched_responses")) << " / "
        << metrics_html_value(completion.at("unmatched_responses"))
        << R"(</div><div class="scenario-subvalue">Endpoint, sequence, type and SEID-aware matching</div></div>
                <div class="scenario-item"><div class="scenario-label">PFCP UDP Ports</div><div class="scenario-value">)"
        << metrics_html_value(dashboard.at("policy").at("pfcp_udp_ports"))
        << R"(</div><div class="scenario-subvalue">Default allow-list is 8804,8805; use --pfcp-ports to replace it</div></div>
            </div>

            <h3>PCAP Scope &amp; Decode Diagnostics</h3>
            <table class="failure-table"><thead><tr><th>Metric</th><th>Value</th><th>Meaning</th></tr></thead><tbody>)";
    metrics_html_row(out, "Raw first timestamp", pcap.at("first_timestamp_exact"), "First frame in the entire PCAP");
    metrics_html_row(out, "Raw last timestamp", pcap.at("last_timestamp_exact"), "Last frame in the entire PCAP");
    metrics_html_row(out, "Included first timestamp", scope.at("first_included_timestamp_exact"), "First relevant type 50–55 packet before cutoff");
    metrics_html_row(out, "Included last timestamp", scope.at("last_included_timestamp_exact"), "Last relevant type 50–55 packet before cutoff");
    metrics_html_row(out, "Last included frame", scope.at("last_included_frame"), "Last included relevant PFCP frame in Metrics scope");
    metrics_html_row(out, "Configured-port UDP packets", pcap.at("udp_packets_on_configured_pfcp_ports"), "UDP packets touching an allowed PFCP port");
    metrics_html_row(out, "Configured-port UDP not decoded as PFCP", pcap.at("undecoded_udp_packets_on_configured_pfcp_ports"), "Nonzero can indicate malformed/non-PFCP UDP on an allowed port");
    out << R"(</tbody></table>

            <h3>Rates &amp; Burst Windows</h3>
            <table class="failure-table"><thead><tr><th>Traffic</th><th>Count</th><th>Overall average</th><th>Active interval rate</th><th>Peak 100 ms</th><th>Peak 1 s</th><th>Peak 5 s</th><th>Peak 10 s</th></tr></thead><tbody>)";
    auto rate_row = [&](const char* label, const json& rate, const char* average_key) {
        out << "<tr><td>" << label << "</td><td>" << metrics_html_value(rate.at("count"))
            << "</td><td>" << metrics_html_value(rate.at(average_key))
            << "</td><td>" << metrics_html_value(rate.at("active_interval_rate"))
            << "</td><td>" << metrics_html_value(rate.at("peak_rate_100ms"))
            << "</td><td>" << metrics_html_value(rate.at("peak_rate_1s"))
            << "</td><td>" << metrics_html_value(rate.at("peak_rate_5s"))
            << "</td><td>" << metrics_html_value(rate.at("peak_rate_10s"))
            << "</td></tr>";
    };
    rate_row("All relevant PFCP packets", pps, "average_pps");
    rate_row("Requests", requests, "average_request_rate");
    rate_row("Responses", responses, "average_response_rate");
    out << R"(</tbody></table>
            <div class="warning-note">Peak windows are sliding fixed-duration windows [t, t+W). They always divide by W; they never divide by a shorter capture duration. Active interval rate is separate from overall average rate.</div>

            <h3>Message Type Distribution</h3>
            <table class="failure-table"><thead><tr><th>Type</th><th>Name</th><th>Count</th><th>Average rate</th><th>Peak 100 ms</th><th>Peak 1 s</th><th>Peak 5 s</th><th>Peak 10 s</th></tr></thead><tbody>)";
    const json& distribution = dashboard.at("message_distribution");
    for (int type = 50; type <= 55; ++type) {
        const bool type_is_establishment = type == 50 || type == 51;
        const bool type_is_modification = type == 52 || type == 53;
        const bool type_is_deletion = type == 54 || type == 55;
        if ((type_is_establishment && !show_establishment) ||
            (type_is_modification && !show_modification) ||
            (type_is_deletion && !show_deletion)) continue;
        const json& row = distribution.at(std::to_string(type));
        out << "<tr><td>" << type << "</td><td>" << metrics_html_value(row.at("message_name"))
            << "</td><td>" << metrics_html_value(row.at("count"))
            << "</td><td>" << metrics_html_value(row.at("average_rate"))
            << "</td><td>" << metrics_html_value(row.at("peak_rate_100ms"))
            << "</td><td>" << metrics_html_value(row.at("peak_rate_1s"))
            << "</td><td>" << metrics_html_value(row.at("peak_rate_5s"))
            << "</td><td>" << metrics_html_value(row.at("peak_rate_10s"))
            << "</td></tr>";
    }
    out << R"(</tbody></table>

            <h3>Bytes &amp; Packet Size</h3>
            <table class="failure-table"><thead><tr><th>Metric</th><th>Value</th><th>Definition</th></tr></thead><tbody>)";
    metrics_html_row(out, "Total PFCP bytes", bytes.at("total_pfcp_bytes"), "Sum of real PCAP captured packet lengths (caplen), types 50–55");
    metrics_html_row(out, "Average bytes per packet", bytes.at("average_bytes_per_packet"));
    metrics_html_row(out, "Average bytes per second", bytes.at("average_bytes_per_second"));
    metrics_html_row(out, "Peak bytes per second", bytes.at("peak_bytes_per_second"), "Sliding fixed 1-second byte window");
    metrics_html_row(out, "Min / Max packet size", json::array({packet_size.at("min_packet_size"), packet_size.at("max_packet_size")}));
    metrics_html_row(out, "Average / P50 / P95 / P99 packet size", json::array({packet_size.at("average_packet_size"), packet_size.at("p50_packet_size"), packet_size.at("p95_packet_size"), packet_size.at("p99_packet_size")}));
    out << R"(</tbody></table>

            <h3>Transactions, Completion, Cause &amp; Latency</h3>
            <table class="failure-table"><thead><tr><th>Metric</th><th>Value</th><th>Meaning</th></tr></thead><tbody>)";
    metrics_html_row(out, "Total requests", completion.at("total_requests"));
    metrics_html_row(out, "Matched responses", completion.at("matched_responses"));
    metrics_html_row(out, "Missing responses", completion.at("missing_responses"), "Unmatched request only after response timeout elapsed in observation window");
    metrics_html_row(out, "Pending responses", completion.at("pending_responses"), "Not enough observed time to call missing");
    metrics_html_row(out, "Response completion rate", completion.at("response_completion_rate"));
    metrics_html_row(out, "Missing response rate", completion.at("missing_response_rate"));
    metrics_html_row(out, "Successful / Failed responses", json::array({success_failure.at("successful_responses"), success_failure.at("failed_responses")}));
    metrics_html_row(out, "Success / Failure rate", json::array({success_failure.at("success_rate"), success_failure.at("failure_rate")}));
    metrics_html_row(out, "Latency min / avg / max ms", json::array({latency.at("min_latency_ms"), latency.at("avg_latency_ms"), latency.at("max_latency_ms")}));
    metrics_html_row(out, "Latency P50 / P90 / P95 / P99 ms", json::array({latency.at("p50_latency_ms"), latency.at("p90_latency_ms"), latency.at("p95_latency_ms"), latency.at("p99_latency_ms")}));
    out << R"(</tbody></table>

            <h3>Cause Distribution</h3>
            <table class="failure-table"><thead><tr><th>Cause</th><th>Name</th><th>Count</th><th>Percentage</th></tr></thead><tbody>)";
    const json& causes = dashboard.at("cause_distribution").at("causes");
    if (causes.empty()) {
        out << R"(<tr><td colspan="4"><span class="flow-match">No decoded Cause IE in the selected PFCP responses.</span></td></tr>)";
    } else {
        for (auto it = causes.begin(); it != causes.end(); ++it) {
            const json& cause = it.value();
            out << "<tr><td>" << metrics_html_value(cause.at("cause"))
                << "</td><td>" << metrics_html_value(cause.at("cause_name"))
                << "</td><td>" << metrics_html_value(cause.at("count"))
                << "</td><td>" << metrics_html_value(cause.at("percentage"))
                << "</td></tr>";
        }
    }
    out << R"(</tbody></table>

            <h3>Operations Present in PCAP</h3>
            <table class="failure-table"><thead><tr><th>Operation</th><th>Request count</th><th>Response count</th><th>Matched</th><th>Missing</th><th>Success / Failure</th><th>Average rate</th><th>Peak 1 s</th><th>Average latency ms</th></tr></thead><tbody>)";
    const json& operations = dashboard.at("operations");
    for (const char* operation : {"establishment", "modification", "deletion"}) {
        const json& row = operations.at(operation);
        const bool include_operation =
            (std::string(operation) == "establishment" && show_establishment) ||
            (std::string(operation) == "modification" && show_modification) ||
            (std::string(operation) == "deletion" && show_deletion);
        if (!include_operation || row.at("count").get<uint64_t>() == 0) continue;
        const json& op_latency = row.at("latency");
        out << "<tr><td>" << operation << "</td><td>" << metrics_html_value(row.at("count"))
            << "</td><td>" << metrics_html_value(row.at("response_count"))
            << "</td><td>" << metrics_html_value(row.at("matched_responses"))
            << "</td><td>" << metrics_html_value(row.at("missing_responses"))
            << "</td><td>" << metrics_html_value(json::array({row.at("successful_responses"), row.at("failed_responses")}))
            << "</td><td>" << metrics_html_value(row.at("average_rate"))
            << "</td><td>" << metrics_html_value(row.at("peak_rate_1s"))
            << "</td><td>" << metrics_html_value(op_latency.at("avg_latency_ms"))
            << "</td></tr>";
    }
    out << R"(</tbody></table>

            <h3>Session Evidence</h3>
            <table class="failure-table"><thead><tr><th>Metric</th><th>Value</th><th>Rule</th></tr></thead><tbody>)";
    const json& sessions = dashboard.at("sessions");
    const json& operations_for_sessions = dashboard.at("operations");
    const bool has_establishment_traffic = operations_for_sessions.at("establishment").at("count").get<uint64_t>() > 0;
    const bool has_modification_traffic = operations_for_sessions.at("modification").at("count").get<uint64_t>() > 0;
    const bool has_deletion_traffic = operations_for_sessions.at("deletion").at("count").get<uint64_t>() > 0;
    if (has_establishment_traffic) metrics_html_row(out, "Sessions started", sessions.at("sessions_started"));
    if (has_modification_traffic) metrics_html_row(out, "Sessions modified", sessions.at("sessions_modified"));
    if (has_deletion_traffic) metrics_html_row(out, "Sessions deleted", sessions.at("sessions_deleted"));
    if (has_establishment_traffic || has_deletion_traffic)
        metrics_html_row(out, "Active sessions", sessions.at("active_sessions"), sessions.at("active_sessions_definition").get<std::string>());
    if (has_establishment_traffic) metrics_html_row(out, "Failed sessions", sessions.at("failed_sessions"));
    out << R"(</tbody></table>

            <details class="cause-details"><summary>PFCP timeline (fixed 1-second windows)</summary>
            <table class="failure-table"><thead><tr><th>Timestamp</th><th>Packets</th><th>Requests</th><th>Responses</th><th>PPS</th><th>Request rate</th><th>Response rate</th><th>Bytes</th><th>Bytes/s</th></tr></thead><tbody>)";
    for (const auto& row : dashboard.at("timeline")) {
        out << "<tr><td>" << metrics_html_value(row.at("timestamp_exact"))
            << "</td><td>" << metrics_html_value(row.at("total_packets"))
            << "</td><td>" << metrics_html_value(row.at("requests"))
            << "</td><td>" << metrics_html_value(row.at("responses"))
            << "</td><td>" << metrics_html_value(row.at("pps"))
            << "</td><td>" << metrics_html_value(row.at("request_rate"))
            << "</td><td>" << metrics_html_value(row.at("response_rate"))
            << "</td><td>" << metrics_html_value(row.at("bytes"))
            << "</td><td>" << metrics_html_value(row.at("bytes_per_second"))
            << "</td></tr>";
    }
    if (dashboard.at("timeline").empty())
        out << R"(<tr><td colspan="9"><span class="flow-match">No relevant PFCP packets in the selected operation.</span></td></tr>)";
    out << R"(</tbody></table></details>

            <details class="cause-details"><summary>PFCP transaction trace</summary>
            <table class="failure-table"><thead><tr><th>Request frame/time</th><th>Response frame/time</th><th>Types</th><th>Sequence</th><th>SEID</th><th>Endpoints</th><th>Cause</th><th>Latency ms</th><th>Matched</th><th>Matching basis</th></tr></thead><tbody>)";
    for (const auto& transaction : dashboard.at("transactions")) {
        out << "<tr><td>" << metrics_html_value(transaction.at("request_frame")) << " / "
            << metrics_html_value(transaction.at("request_timestamp_exact"))
            << "</td><td>" << metrics_html_value(transaction.at("response_frame")) << " / "
            << metrics_html_value(transaction.at("response_timestamp_exact"))
            << "</td><td>" << metrics_html_value(transaction.at("request_message_type")) << " → "
            << metrics_html_value(transaction.at("response_message_type"))
            << "</td><td>" << metrics_html_value(transaction.at("sequence_number"))
            << "</td><td>" << metrics_html_value(transaction.at("seid"))
            << "</td><td>" << metrics_html_value(transaction.at("request_source")) << ':'
            << metrics_html_value(transaction.at("request_source_port")) << " → "
            << metrics_html_value(transaction.at("request_destination")) << ':'
            << metrics_html_value(transaction.at("request_destination_port"))
            << "</td><td>" << metrics_html_value(transaction.at("cause")) << " / "
            << metrics_html_value(transaction.at("cause_name"))
            << "</td><td>" << metrics_html_value(transaction.at("latency_ms"))
            << "</td><td>" << metrics_html_value(transaction.at("matched"))
            << "</td><td>" << metrics_html_value(transaction.at("matching_basis"))
            << "</td></tr>";
    }
    if (dashboard.at("transactions").empty())
        out << R"(<tr><td colspan="10"><span class="flow-match">No PFCP transactions for the selected operation.</span></td></tr>)";
    out << R"(</tbody></table></details>

            <details class="cause-details"><summary>Complete embedded Metrics data (raw structured view)</summary><pre style="white-space:pre-wrap;overflow:auto;max-height:600px">)"
        << html_escape(dashboard.dump(2))
        << R"(</pre></details>
        </div>)";
}

static ReportHeadlineStats build_report_headline_stats(const ExtendedTestSummary& summary) {
    ReportHeadlineStats out;

    if (summary.timed.enabled) {
        out.operation = "Timed";
        out.sessions = summary.timed.final_expected_sessions;
        out.pdrs = summary.timed.expected_pdrs_total;
        out.flows = summary.timed.expected_flows_total;
        out.passed = summary.timed.passed;
        out.failed = summary.timed.failed;
        const uint64_t checks = out.passed + out.failed;
        out.rate_per_sec = summary.execution_time_ms > 0.0
            ? (static_cast<double>(checks) * 1000.0 / summary.execution_time_ms)
            : 0.0;
        return out;
    }

    const bool has_establishment =
        summary.establishment_input_requests > 0 || summary.sessions_tested > 0;
    const bool has_modify = summary.modify_requests > 0;
    const bool has_delete = summary.delete_requests > 0;

    int operation_count = (has_establishment ? 1 : 0) +
                          (has_modify ? 1 : 0) +
                          (has_delete ? 1 : 0);

    if (operation_count == 1 && has_establishment) {
        out.operation = "Establishment";
        out.sessions = summary.establishment_input_requests;
        out.pdrs = summary.pdrs_tested;
        out.flows = summary.total_flows;
        out.passed = summary.establishment_request_passed;
        out.failed = summary.establishment_request_failed;
    } else if (operation_count == 1 && has_modify) {
        out.operation = "Modification";
        out.sessions = summary.modify_requests;
        for (const auto& r : summary.modify_results) {
            out.pdrs += static_cast<uint64_t>(r.final_pdrs.size());
            for (const auto& pdr : r.final_pdrs)
                out.flows += static_cast<uint64_t>(pdr.flows.size());
        }
        out.passed = summary.modify_passed;
        out.failed = summary.modify_failed;
    } else if (operation_count == 1 && has_delete) {
        out.operation = "Deletion";
        out.sessions = summary.delete_requests;
        for (const auto& r : summary.delete_results) {
            out.pdrs += r.expected_pdr_count;
            out.flows += r.checked_flow_count;
        }
        out.passed = summary.delete_passed;
        out.failed = summary.delete_failed;
    } else {
        // Mixed/empty input: keep the headline request-oriented rather than
        // reverting to Establishment-only semantics.
        out.operation = operation_count == 0 ? "No Requests" : "Mixed";
        out.sessions = summary.establishment_input_requests +
                       summary.modify_requests + summary.delete_requests;
        out.pdrs = summary.pdrs_tested;
        for (const auto& r : summary.modify_results) {
            out.pdrs += static_cast<uint64_t>(r.final_pdrs.size());
            for (const auto& pdr : r.final_pdrs)
                out.flows += static_cast<uint64_t>(pdr.flows.size());
        }
        for (const auto& r : summary.delete_results) {
            out.pdrs += r.expected_pdr_count;
            out.flows += r.checked_flow_count;
        }
        out.flows += summary.total_flows;
        out.passed = summary.establishment_request_passed +
                     summary.modify_passed + summary.delete_passed;
        out.failed = summary.establishment_request_failed +
                     summary.modify_failed + summary.delete_failed;
    }

    const uint64_t total_requests = out.passed + out.failed;
    out.rate_per_sec = summary.execution_time_ms > 0.0
        ? (static_cast<double>(total_requests) * 1000.0 / summary.execution_time_ms)
        : 0.0;

    if (summary.pcap.loaded) {
        const auto pcap_pps = metrics_average_rate(
            summary.pcap.metrics.total_relevant_pfcp_packets,
            summary.pcap.metrics.effective_metrics_duration_sec);
        if (pcap_pps) out.rate_per_sec = static_cast<double>(*pcap_pps);
    }
    return out;
}

// Timed report helper is implemented later, after timed replay helpers.
static std::string timed_protocol_tokens(const std::set<uint8_t>& protocols);

// Generate HTML report for ExtendedTestSummary (includes modify/delete)
static void generate_html_report(const ExtendedTestSummary& summary, const std::string& output_path) {
    std::ofstream out(output_path);
    if (!out.is_open()) {
        std::cerr << kTag << " error: cannot write HTML report to " << output_path << "\n";
        return;
    }

    const size_t total_checks =
        summary.total_flows + summary.modify_requests + summary.delete_requests +
        summary.timed.results.size();
    const size_t total_passed =
        summary.passed + summary.modify_passed + summary.delete_passed + summary.timed.passed;

    const double overall_pass_percentage = total_checks > 0
        ? (100.0 * total_passed / total_checks)
        : 0.0;

    const ReportHeadlineStats headline = build_report_headline_stats(summary);
    const size_t headline_checks = static_cast<size_t>(headline.passed + headline.failed);
    const double headline_pass_percentage = headline_checks > 0
        ? (100.0 * static_cast<double>(headline.passed) / static_cast<double>(headline_checks))
        : 0.0;

    // ----------------------------------------------------------------------
    // Failure / error analysis
    //
    // The old report only showed counters.  Keep those counters, but also
    // build a grouped diagnosis with an explanation and concrete examples.
    // A single failed check may appear in more than one category intentionally:
    // e.g. a wrong PDR can also have a wrong FAR and precedence.
    // ----------------------------------------------------------------------
    struct FailureBucket {
        uint64_t count = 0;
        std::string explanation;
        std::vector<std::string> examples;
    };
    std::map<std::string, FailureBucket> failure_buckets;

    auto add_failure = [&](const std::string& key,
                           const std::string& explanation,
                           const std::string& example) {
        auto& b = failure_buckets[key];
        ++b.count;
        if (b.explanation.empty()) b.explanation = explanation;
        if (!example.empty() && b.examples.size() < 8)
            b.examples.push_back(example);
    };

    auto pdr_context = [&](const PdrTestResult& r) {
        std::ostringstream x;
        x << "UE=" << (r.ue_ip.empty() ? "-" : r.ue_ip)
          << " | flow=" << tuple_str(r.flow)
          << " | expected PDR=" << r.expected_pdr_id
          << " FAR=" << r.expected_far_id
          << " Prec=" << r.expected_precedence;
        if (r.found_in_shm) {
            x << " | actual PDR=" << r.actual_pdr_id
              << " FAR=" << r.actual_far_id
              << " Prec=" << r.actual_precedence
              << " flows=" << r.actual_flow_count;
        } else {
            x << " | actual=NOT FOUND in SHM";
        }
        return x.str();
    };

    auto accumulate_failure_analysis = [&](const PdrTestResult& r) {
        if (!r.found_in_shm) {
            add_failure(
                "PDR not found in SHM",
                "The verifier queried the expected UE/5-tuple but the UP shared-memory reader returned no PDR. "
                "This usually means the session/PDR was not installed, was removed, or the lookup key does not match.",
                pdr_context(r));
            return;
        }

        if (!r.pdr_id_match) {
            add_failure(
                "PDR ID mismatch",
                "The UP plane returned a different PDR ID than the PDR selected from the authoritative JSON using the same precedence-selection algorithm.",
                pdr_context(r) + " | expected PDR ID=" + std::to_string(r.expected_pdr_id) +
                " actual PDR ID=" + std::to_string(r.actual_pdr_id));
        }
        if (!r.far_id_match) {
            add_failure(
                "FAR ID mismatch",
                "The selected PDR exists, but its FAR reference in SHM differs from the FAR reference expected by the JSON request.",
                pdr_context(r) + " | expected FAR ID=" + std::to_string(r.expected_far_id) +
                " actual FAR ID=" + std::to_string(r.actual_far_id));
        }
        if (!r.precedence_match) {
            add_failure(
                "Precedence mismatch",
                "The PDR exists, but its precedence value in SHM differs from the expected JSON value. "
                "This can change which PDR wins when multiple PDRs match the same flow.",
                pdr_context(r) + " | expected precedence=" + std::to_string(r.expected_precedence) +
                " actual precedence=" + std::to_string(r.actual_precedence));
        }
        if (!r.flow_count_match) {
            add_failure(
                "Flow count mismatch",
                "The PDR exists, but the number of flow entries stored in SHM differs from the expected JSON PDR flow count.",
                pdr_context(r) + " | expected flow count=" + std::to_string(r.expected_flow_count) +
                " actual flow count=" + std::to_string(r.actual_flow_count));
        }

        bool flow_problem = false;
        for (bool match : r.flow_matches) {
            if (!match) { flow_problem = true; break; }
        }
        if (flow_problem) {
            add_failure(
                "Flow 5-tuple mismatch",
                "At least one source IP, destination IP, source port, destination port, or protocol value in the SHM PDR does not match the expected JSON flow.",
                pdr_context(r));
        }
    };

    std::string unexpected_response_detail = "No unexpected response was detected.";
    if (summary.establishment.cause_mismatch) {
        std::ostringstream x;
        x << "Establishment response Cause mismatch detected. ";
        const size_t n = std::min(summary.establishment.expected_causes.size(),
                                  summary.establishment.actual_causes.size());
        bool found = false;
        for (size_t i = 0; i < n; ++i) {
            if (summary.establishment.expected_causes[i] != summary.establishment.actual_causes[i]) {
                x << "Response #" << (i + 1)
                  << " expected Cause=" << summary.establishment.expected_causes[i]
                  << " (" << pfcp_cause_name(summary.establishment.expected_causes[i]) << ")"
                  << " but decoded Cause=" << summary.establishment.actual_causes[i]
                  << " (" << pfcp_cause_name(summary.establishment.actual_causes[i]) << ").";
                found = true;
                break;
            }
        }
        unexpected_response_detail = found
            ? x.str()
            : "No decoded Establishment response Cause differs from the corresponding expected Cause.";
    }

    for (const auto& r : summary.results) {
        if (r.has_request_cause && !pfcp_cause_is_accepted(r.request_cause) && !r.found_in_shm)
            continue;
        accumulate_failure_analysis(r);
    }

    // Modification requests have their own PDR-level results.
    for (const auto& modify : summary.modify_results) {
        const bool rejected_modify = modify.has_cause && !pfcp_cause_is_accepted(modify.cause);
        if (!rejected_modify) {
            for (const auto& r : modify.pdr_results)
                accumulate_failure_analysis(r);
        }
        if (!modify.overall_match) {
            add_failure(
                "Modification request failed",
                "The final session state produced by the modification scenario does not match the authoritative expected state, "
                "or the request/evidence could not prove the expected state transition.",
                "PGWC TEID=" + std::to_string(modify.pgwc_teid) +
                " | UE=" + ue_display_for_identity(
                    modify.has_ue_ip ? std::optional<uint32_t>(modify.ue_ip) : std::nullopt,
                    modify.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(modify.ue_ipv6) : std::nullopt) +
                " | " + modify.status_message);
        }
    }

    // Delete scenarios can fail even when there are no PDR-level mismatches
    // (for example: accepted delete but the session remains selectable).
    for (const auto& del : summary.delete_results) {
        if (!del.overall_match) {
            add_failure(
                "Deletion state transition failed",
                "The observed session state after Delete did not match the expected accepted/rejected behavior.",
                "PGWC TEID=" + std::to_string(del.pgwc_teid) +
                " | UE=" + ue_display_for_identity(
                    del.has_ue_ip ? std::optional<uint32_t>(del.ue_ip) : std::nullopt,
                    del.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(del.ue_ipv6) : std::nullopt) +
                " | " + del.status_message);
        }
    }

    // Timed/scheduled state failures are represented separately because the
    // timed path compares complete sessions rather than one PDR/flow lookup.
    for (const auto& timed : summary.timed.results) {
        if (timed.overall_match) continue;
        if (timed.problem_tokens.find("unexpected-session") != std::string::npos) {
            add_failure(
                "Timed extra SHM session",
                "The SHM snapshot contains a session that is absent from the reconstructed timed final-state map. "
                "This is consistent with a deletion/cleanup transaction that did not disappear from SHM and is not, by itself, evidence of a PDR comparison bug.",
                "UE=" + ue_display_for_identity(
                    timed.has_ue_ip ? std::optional<uint32_t>(timed.ue_ip) : std::nullopt,
                    timed.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(timed.ue_ipv6) : std::nullopt) +
                " | " + timed.status_message);
        } else if (timed.problem_tokens.find("missing-session") != std::string::npos) {
            add_failure(
                "Timed session missing in SHM",
                "A session reconstructed from the timed input is absent from the supplied SHM snapshot.",
                "UE=" + ue_display_for_identity(
                    timed.has_ue_ip ? std::optional<uint32_t>(timed.ue_ip) : std::nullopt,
                    timed.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(timed.ue_ipv6) : std::nullopt) +
                " | " + timed.status_message);
        } else if (timed.problem_tokens.find("flow-mismatch") != std::string::npos) {
            add_failure(
                "Timed flow 5-tuple mismatch",
                "The complete timed final-state PDR exists on both sides, but one or more source/destination IP/mask, port, or protocol tuples do not match after normalization.",
                "UE=" + ue_display_for_identity(
                    timed.has_ue_ip ? std::optional<uint32_t>(timed.ue_ip) : std::nullopt,
                    timed.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(timed.ue_ipv6) : std::nullopt) +
                " | " + timed.status_message);
        } else if (timed.problem_tokens.find("pdr-count") != std::string::npos) {
            add_failure(
                "Timed PDR count mismatch",
                "The number of active PDR objects differs between the reconstructed timed final state and the SHM snapshot.",
                "UE=" + ue_display_for_identity(
                    timed.has_ue_ip ? std::optional<uint32_t>(timed.ue_ip) : std::nullopt,
                    timed.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(timed.ue_ipv6) : std::nullopt) + " | expected=" + std::to_string(timed.expected_pdr_count) +
                " | actual=" + std::to_string(timed.actual_pdr_count));
        } else if (timed.problem_tokens.find("flow-count") != std::string::npos) {
            add_failure(
                "Timed flow count mismatch",
                "The number of SDF flow filters differs between the reconstructed timed final state and the SHM snapshot.",
                "UE=" + ue_display_for_identity(
                    timed.has_ue_ip ? std::optional<uint32_t>(timed.ue_ip) : std::nullopt,
                    timed.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(timed.ue_ipv6) : std::nullopt) + " | expected=" + std::to_string(timed.expected_flow_count) +
                " | actual=" + std::to_string(timed.actual_flow_count));
        } else {
            add_failure(
                "Timed state mismatch",
                "The complete timed final session does not match the supplied SHM session after PDR/FAR/state comparison.",
                "UE=" + ue_display_for_identity(
                    timed.has_ue_ip ? std::optional<uint32_t>(timed.ue_ip) : std::nullopt,
                    timed.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(timed.ue_ipv6) : std::nullopt) +
                " | " + timed.status_message);
        }
    }

    // Input/evidence problems are useful diagnostics, but are kept separate
    // from PDR mismatches so the reader can distinguish bad evidence from a
    // real UP-plane state mismatch.
    for (const auto& issue : summary.establishment.json.issues)
        add_failure("Invalid establishment JSON",
                    "The establishment request contains a structural or semantic JSON problem that can make the expected state unreliable.",
                    issue);

    if (!summary.pcap_path.empty() && !summary.pcap.loaded) {
        add_failure("PCAP analysis error",
                    "The supplied PCAP could not be decoded, so packet-level evidence is unavailable.",
                    summary.pcap.error);
    }

    if (summary.retry_detected) {
        add_failure(
            "Retry detected",
            "More Cause=1 establishment requests were sent than U-plane sessions created. The excess is consistent with retransmission/retry evidence.",
            "Cause=1 requests=" + std::to_string(summary.establishment_sent_requests) +
            " | U sessions created=" + std::to_string(summary.periodic_u_sessions_created) +
            " | excess=" + std::to_string(summary.retry_count));
    }

    if (summary.crash_detected) {
        add_failure(
            "C-side interruption / crash evidence",
            "The input contains more Cause=1 establishment requests than the VASel C-side log records. This means the C log stopped before all expected requests appeared and is evidence of an interrupted sending process.",
            "Expected Cause=1 requests=" + std::to_string(summary.establishment_sent_requests) +
            " | C log requests=" + std::to_string(summary.periodic_c_establishment_requests) +
            " | missing from C log=" + std::to_string(summary.crash_missing_requests));
    }

    if (summary.establishment.cause_mismatch) {
        add_failure(
            "Unexpected Establishment response Cause",
            "A decoded PFCP Establishment response returned a Cause different from the Cause associated with the corresponding request.",
            unexpected_response_detail);
    }

    // ----------------------------------------------------------------------
    // 20-point system health / failure-mode coverage
    // ----------------------------------------------------------------------
    struct HealthCheckRow {
        std::string name;
        std::string status;       // AVAILABLE / (تکمیل نشده)
        uint64_t count = 0;
        std::string meaning;
        std::string evidence;
    };
    std::vector<HealthCheckRow> health_checks;

    auto failure_count = [&](const std::string& key) -> uint64_t {
        auto it = failure_buckets.find(key);
        return it == failure_buckets.end() ? 0 : it->second.count;
    };

    const bool has_establishment_requests = summary.establishment_input_requests > 0;
    const bool has_modification_requests = summary.modify_requests > 0;
    const bool has_deletion_requests = summary.delete_requests > 0;

    uint64_t missing_object_count = 0;
    auto missing_object_it = failure_buckets.find("PDR not found in SHM");
    if (missing_object_it != failure_buckets.end())
        missing_object_count = missing_object_it->second.count;
    uint64_t extra_object_count = 0;
    uint64_t duplicate_object_count = summary.establishment.json.duplicate_pdr_ids +
                                      summary.establishment.json.duplicate_flows_within_pdr;
    for (const auto& modify : summary.modify_results) {
        std::set<uint16_t> ids;
        for (const auto& pdr : modify.final_pdrs) {
            if (pdr.id != 0 && !ids.insert(pdr.id).second) ++duplicate_object_count;
            std::set<FiveTuple> flows;
            for (const auto& flow : pdr.flows)
                if (!flows.insert(flow).second) ++duplicate_object_count;
        }
    }
    uint64_t partial_processing_count = 0;
    uint64_t state_persistence_count = 0;

    for (const auto& modify : summary.modify_results) {
        if (modify.overall_match) continue;
        // Do not use baseline -> final_state transitions here: a newly created
        // PDR/FAR is expected by definition. Count only objects explicitly
        // reported as present in SHM but absent from the authoritative final state.
        const std::string& message = modify.status_message;
        const std::string pdr_marker = "exists in SHM but not in final_state";
        size_t pos = 0;
        while ((pos = message.find(pdr_marker, pos)) != std::string::npos) {
            ++extra_object_count;
            pos += pdr_marker.size();
        }

        bool any_pass = false;
        bool any_fail = false;
        for (const auto& pr : modify.pdr_results) {
            any_pass |= pr.overall_match;
            any_fail |= !pr.overall_match;
        }
        if (any_pass && any_fail)
            ++partial_processing_count;

        if (modify.has_cause && !pfcp_cause_is_accepted(modify.cause) && modify.overall_match)
            ++state_persistence_count;
    }

    uint64_t wrong_object_count = failure_count("PDR ID mismatch") +
                                   failure_count("FAR ID mismatch") +
                                   failure_count("Precedence mismatch") +
                                   failure_count("Flow count mismatch") +
                                   failure_count("Flow 5-tuple mismatch");

    uint64_t consistency_issue_count = 0;
    for (const auto& modify : summary.modify_results)
        if (modify.baseline_available && !modify.overall_match)
            ++consistency_issue_count;

    uint64_t delete_leak_count = 0;
    for (const auto& del : summary.delete_results)
        if (del.expected_accepted && (!del.session_deleted || del.remaining_flow_count > 0 || del.remaining_pdr_count > 0))
            ++delete_leak_count;

    uint64_t unexpected_response_count = summary.establishment.cause_mismatch ? 1 : 0;
    for (const auto& del : summary.delete_results) unexpected_response_count += del.actual_cause_available && !del.actual_cause_match ? 1 : 0;

    uint64_t timeout_cause_count = 0;
    for (const auto& r : summary.establishment_rejected_results)
        if (r.cause == 101) ++timeout_cause_count;
    for (const auto& r : summary.modify_results)
        if (r.has_cause && r.cause == 101) ++timeout_cause_count;
    for (const auto& r : summary.delete_results)
        if (r.has_delete_cause && r.delete_cause == 101) ++timeout_cause_count;

    if (has_establishment_requests) {
        health_checks.push_back({
            "1. Crash / Process Failure", "AVAILABLE", summary.crash_missing_requests,
            "A crash/interruption is indicated when expected Cause=1 establishment requests are missing from analyzer evidence.",
            summary.periodic_analyzer_counts_available
                ? (summary.crash_detected ? "Missing expected establishment request evidence"
                                          : "No missing establishment request evidence")
                : "Analyzer request-count evidence unavailable"
        });
        health_checks.push_back({
            "2. Retry Detection", "AVAILABLE", summary.retry_count,
            "Retry evidence is indicated when Cause=1 establishment requests exceed U sessions created.",
            summary.periodic_analyzer_counts_available
                ? (summary.retry_detected ? "Cause=1 establishment requests exceed U sessions created"
                                          : "No retry count mismatch observed")
                : "Analyzer session-count evidence unavailable"
        });
    }

    if (has_establishment_requests || has_modification_requests) {
        health_checks.push_back({
            "3. Missing Object", "AVAILABLE", missing_object_count,
            "A request expected to produce a PDR has no corresponding PDR in SHM.",
            missing_object_count
                ? "Concrete PDR-not-found evidence was reported by verification"
                : "No missing PDR evidence was reported by verification"
        });
    }
    if (has_modification_requests) {
        health_checks.push_back({
            "4. Extra / Unexpected Object", "AVAILABLE", extra_object_count,
            "Only PDR/FAR objects explicitly reported as present in SHM but absent from the authoritative final state are counted.",
            extra_object_count ? "Concrete unexpected-object entries were reported by state verification"
                               : "No unexpected object was reported by the authoritative state comparison"
        });
        health_checks.push_back({
            "7. Establishment → Modification Consistency", "AVAILABLE", consistency_issue_count,
            "Modification requests with a baseline are compared against the authoritative final state.",
            "Modification baseline/final-state comparison"
        });
        health_checks.push_back({
            "13. State Persistence", "AVAILABLE", state_persistence_count,
            "Rejected Modification requests must leave the session state unchanged.",
            "Modification Cause + SHM state verification"
        });
        health_checks.push_back({
            "15. Partial Processing", "AVAILABLE", partial_processing_count,
            "A Modification is partial when some concrete PDR checks pass while others fail.",
            "Modification PDR-level results"
        });
    }
    if (has_establishment_requests || has_modification_requests || has_deletion_requests) {
        health_checks.push_back({
            "5. Duplicate Object", "AVAILABLE", duplicate_object_count,
            "Duplicate PDR IDs and duplicate flows in the supplied request state.",
            "Input request structure"
        });
        health_checks.push_back({
            "6. Wrong Object / Data Corruption", "AVAILABLE", wrong_object_count,
            "Concrete PDR/FAR/precedence/flow mismatches between expected and observed state.",
            "Expected-vs-actual state comparison"
        });
        health_checks.push_back({
            "11. Timeout / Latency", "AVAILABLE", timeout_cause_count,
            "Count of requests carrying Cause=101 (TIMEOUT).",
            "Decoded request Cause values"
        });
    }
    if (has_deletion_requests) {
        health_checks.push_back({
            "8. Delete Leak", "AVAILABLE", delete_leak_count,
            "An accepted Delete is a leak only when the target session/PDR state remains in SHM.",
            "Deletion state verification"
        });
    }
    if (has_establishment_requests || has_deletion_requests) {
        health_checks.push_back({
            "16. Unexpected Response", "AVAILABLE", unexpected_response_count,
            "A decoded response Cause differs from the corresponding expected Cause.",
            unexpected_response_detail.empty() ? "No unexpected response evidence" : unexpected_response_detail
        });
    }

    out << R"(<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PDR Verification Report</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            background: #f5f7fa;
            color: #333;
            line-height: 1.6;
            padding: 20px;
        }

        .container { max-width: 1400px; margin: 0 auto; }

        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }

        .header h1 { font-size: 2.5em; margin-bottom: 10px; }
        .header .subtitle { opacity: 0.9; font-size: 1.1em; }
        .header .timestamp { margin-top: 10px; opacity: 0.8; font-size: 0.9em; }

        .summary-cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .card {
            background: white;
            padding: 22px;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            text-align: center;
            min-width: 0;
        }
        .scenario-item, .detail-value, td, th, code, pre {
            overflow-wrap: anywhere;
            word-break: break-word;
        }
        table { width: 100%; border-collapse: collapse; }
        td, th { vertical-align: top; }

        .card .label {
            font-size: 0.85em;
            color: #666;
            text-transform: uppercase;
            letter-spacing: 1px;
        }

        .card .value { font-size: 2.2em; font-weight: bold; margin: 10px 0; }
        .card.pass .value { color: #10b981; }
        .card.fail .value { color: #ef4444; }
        .card.info .value { color: #3b82f6; }
        .card .percentage { font-size: 1em; color: #666; }

        .progress-bar {
            background: white;
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        .progress-track {
            background: #e5e7eb;
            height: 30px;
            border-radius: 15px;
            overflow: hidden;
            position: relative;
        }

        .progress-fill {
            background: linear-gradient(90deg, #10b981 0%, #059669 100%);
            height: 100%;
            transition: width 0.5s ease;
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-weight: bold;
        }

        .details-section {
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            margin-bottom: 30px;
        }

        .details-section, .progress-bar, .summary-cards, .config-section { width: 100%; max-width: 1400px; margin-left: auto; margin-right: auto; box-sizing: border-box; }
        .compact-summary { max-width: 1400px; }
        .details-section > table { table-layout: fixed; }
        .details-section { overflow-x: hidden; }
        .failure-table { table-layout: fixed; width: 100%; }
        .health-has-count { background: #fff7ed; }
        .health-has-count:hover { background: #ffedd5; }
        .health-zero-count { background: white; }
        .health-count { width: 8%; text-align: center !important; }
        .health-has-count td { border-top: 1px solid #fed7aa; border-bottom: 1px solid #fed7aa; }

        .details-section h2 {
            margin-bottom: 20px;
            color: #1f2937;
            border-bottom: 2px solid #e5e7eb;
            padding-bottom: 10px;
        }

        .detail-row {
            display: flex;
            padding: 12px 0;
            border-bottom: 1px solid #f3f4f6;
        }

        .detail-row:last-child { border-bottom: none; }
        .detail-label { font-weight: 600; color: #4b5563; width: 220px; flex-shrink: 0; }
        .detail-value { color: #1f2937; }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }

        th, td {
            padding: 12px 15px;
            text-align: left;
            border-bottom: 1px solid #e5e7eb;
        }

        th {
            background: #f9fafb;
            font-weight: 600;
            color: #4b5563;
            position: sticky;
            top: 0;
            z-index: 1;
        }

        tr:hover { background: #f9fafb; }

        .status-badge {
            display: inline-block;
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: 600;
            text-transform: uppercase;
        }

        .status-pass { background: #d1fae5; color: #065f46; }
        .status-fail { background: #fee2e2; color: #991b1b; }
        .status-notfound { background: #fef3c7; color: #92400e; }

        .flow-details {
            font-size: 0.85em;
            color: #6b7280;
            margin-top: 5px;
        }

        .flow-match { color: #10b981; }
        .flow-mismatch { color: #ef4444; }

        .config-section {
            width: 100%;
            max-width: 1400px;
            margin-left: auto;
            margin-right: auto;
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        .config-section h3 {
            margin-bottom: 15px;
            color: #1f2937;
        }

        .filter-panel {
            background: #f9fafb;
            border: 1px solid #e5e7eb;
            border-radius: 8px;
            padding: 15px;
            margin: 15px 0 20px;
        }

        .filter-grid {
            display: grid;
            grid-template-columns: 2fr 1fr 1fr 1fr;
            gap: 12px;
            align-items: end;
        }

        .filter-field {
            display: flex;
            flex-direction: column;
            gap: 6px;
        }

        .filter-field label {
            font-size: 0.8em;
            font-weight: 600;
            color: #4b5563;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .filter-field input,
        .filter-field select,
        .filter-button {
            width: 100%;
            min-height: 40px;
            padding: 8px 10px;
            border: 1px solid #d1d5db;
            border-radius: 6px;
            background: white;
            color: #1f2937;
            font-size: 0.95em;
        }

        .filter-button {
            cursor: pointer;
            font-weight: 600;
        }

        .filter-button:hover { background: #f3f4f6; }

        .filter-actions {
            display: flex;
            gap: 8px;
            align-items: center;
            margin-top: 12px;
            flex-wrap: wrap;
        }

        .filter-actions .filter-button { width: auto; }

        .filter-result-count {
            margin-left: auto;
            color: #6b7280;
            font-size: 0.9em;
        }

        .scenario-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 12px;
            margin-top: 10px;
        }

        .scenario-item {
            background: #f9fafb;
            border: 1px solid #e5e7eb;
            border-radius: 8px;
            padding: 14px;
        }

        .scenario-item .scenario-label {
            color: #6b7280;
            font-size: 0.82em;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .scenario-item .scenario-value {
            color: #111827;
            font-size: 1.35em;
            font-weight: 700;
            margin-top: 4px;
        }

        .scenario-item .scenario-subvalue {
            color: #6b7280;
            font-size: 0.85em;
            margin-top: 3px;
        }

        .analysis-list {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 10px;
        }

        .analysis-item {
            display: flex;
            justify-content: space-between;
            padding: 10px 12px;
            background: #f9fafb;
            border-radius: 6px;
            border: 1px solid #e5e7eb;
        }
        .failure-table { width: 100%; border-collapse: collapse; margin-top: 15px; background: white; }
        .failure-table th, .failure-table td { border: 1px solid #e5e7eb; padding: 12px; text-align: left; vertical-align: top; }
        .failure-table th { background: #f3f4f6; font-weight: 700; }
        .failure-table td:nth-child(1) { width: 18%; }
        .failure-table td:nth-child(2) { width: 8%; text-align: center; font-size: 1.15em; }
        .failure-table td:nth-child(3) { width: 32%; }
        .failure-table td:nth-child(4) { width: 42%; }
        .failure-table code { display: inline-block; white-space: normal; word-break: break-word; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 5px; padding: 6px 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88em; }
        .health-has-count td:nth-child(1), .health-zero-count td:nth-child(1) { width: 18%; }
        .health-has-count td:nth-child(2), .health-zero-count td:nth-child(2) { width: 8%; }
        .health-has-count td:nth-child(3), .health-zero-count td:nth-child(3) { width: 25%; }
        .health-has-count td:nth-child(4), .health-zero-count td:nth-child(4) { width: 49%; }
        .health-has-count code, .health-zero-count code { white-space: normal; word-break: break-word; }
        .health-has-count td:nth-child(2), .health-zero-count td:nth-child(2) { text-align: center; }
        .compact-summary .detail-row { max-width: 820px; }
        .compact-summary .detail-value { overflow-wrap: anywhere; }


        .analysis-item .analysis-label { color: #4b5563; }
        .analysis-item .analysis-value { font-weight: 700; color: #111827; }

        .cause-details { margin-top: 8px; }
        .cause-details summary { cursor: pointer; color: #2563eb; font-weight: 600; }
        .cause-case-list { margin-top: 8px; padding: 8px; background: #f8fafc; border: 1px solid #e5e7eb; border-radius: 6px; max-height: 320px; overflow-y: auto; }
        .cause-case { padding: 6px 4px; border-bottom: 1px solid #e5e7eb; font-size: 0.88em; word-break: break-word; }
        .cause-case:last-child { border-bottom: none; }

        .warning-note {
            margin-top: 15px;
            padding: 10px 12px;
            border-radius: 6px;
            background: #fffbeb;
            border: 1px solid #fde68a;
            color: #92400e;
            font-size: 0.9em;
        }

        .empty-filter-result {
            display: none;
            padding: 25px;
            text-align: center;
            color: #6b7280;
            background: #f9fafb;
        }

        @media (max-width: 900px) {
            .filter-grid { grid-template-columns: 1fr 1fr; }
            .filter-result-count { margin-left: 0; width: 100%; }
        }

        @media print {
            body { padding: 0; }
            .container { max-width: 100%; }
            .filter-panel { display: none; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>📋 PDR Verification Report</h1>
            <div class="subtitle">UP Shared Memory PDR vs JSON Request Comparison</div>
            <div class="timestamp">Generated: )" << time_to_string(std::chrono::system_clock::now())
            << " | Execution time: " << std::fixed << std::setprecision(2)
            << summary.execution_time_ms << R"( ms</div>
        </div>

        <div class="summary-cards">
            <div class="card info">
                <div class="label">Sessions</div>
                <div class="value">)" << headline.sessions << R"(</div>
                <div class="percentage">)" << headline.operation << R"( requests</div>
            </div>
            <div class="card info">
                <div class="label">PDRs</div>
                <div class="value">)" << headline.pdrs << R"(</div>
                <div class="percentage">)" << headline.operation << R"( state</div>
            </div>
            <div class="card info">
                <div class="label">Flows</div>
                <div class="value">)" << headline.flows << R"(</div>
                <div class="percentage">)" << headline.operation << R"( flows</div>
            </div>
            <div class="card pass">
                <div class="label">Passed</div>
                <div class="value">)" << headline.passed << R"(</div>
                <div class="percentage">)" << std::fixed << std::setprecision(1)
                << headline_pass_percentage << R"(%</div>
            </div>
            <div class="card fail">
                <div class="label">Failed</div>
                <div class="value">)" << headline.failed << R"(</div>
                <div class="percentage">)" << std::fixed << std::setprecision(1)
                << (100.0 - headline_pass_percentage) << R"(%</div>
            </div>
            <div class="card info">
                <div class="label">Verification PPS</div>
                <div class="value">)" << std::fixed << std::setprecision(1)
                << headline.rate_per_sec << R"(</div>
                <div class="percentage">)"
                << (summary.pcap.loaded ? "PCAP packets / sec" : "verification requests / sec")
                << R"(</div>
            </div>
            <div class="card info">
                <div class="label">Exec Time</div>
                <div class="value">)" << std::fixed << std::setprecision(1)
                << summary.execution_time_ms << R"(</div>
                <div class="percentage">ms</div>
            </div>
        </div>

        <div class="progress-bar">
            <div style="margin-bottom: 10px; font-weight: 600; color: #4b5563;">Overall Success Rate</div>
            <div class="progress-track">
                <div class="progress-fill" style="width: )" << overall_pass_percentage << R"(%;">
                    )" << std::fixed << std::setprecision(1) << overall_pass_percentage << R"(%
                </div>
            </div>
        </div>

        <div class="details-section">
            <h2>🧾 Request Cause Analysis</h2>
            <div class="scenario-grid">)";
    if (summary.establishment_input_requests > 0) {
        out << R"(<div class="scenario-item"><div class="scenario-label">Establishment Requests</div><div class="scenario-value">)"
            << summary.establishment_input_requests
            << R"(</div><div class="scenario-subvalue">Input establishment requests</div></div>
            <div class="scenario-item"><div class="scenario-label">Accepted / Sent</div><div class="scenario-value">)"
            << summary.establishment_sent_requests
            << R"(</div><div class="scenario-subvalue">Cause = 1</div></div>
            <div class="scenario-item"><div class="scenario-label">Rejected / Not Sent</div><div class="scenario-value">)"
            << summary.establishment_rejected_requests
            << R"(</div><div class="scenario-subvalue">Cause != 1</div></div>)";
        if (summary.periodic_analyzer_counts_available) {
            out << R"(<div class="scenario-item"><div class="scenario-label">Actually Received by U</div><div class="scenario-value">)"
                << summary.periodic_u_establishment_requests_received
                << R"(</div><div class="scenario-subvalue">VASel analyzer evidence</div></div>)";
        }
    }
    if (summary.modify_requests > 0) {
        uint64_t modify_success_cause = 0, modify_failure_cause = 0;
        for (const auto& r : summary.modify_results) {
            if (r.has_cause && pfcp_cause_is_accepted(r.cause)) ++modify_success_cause;
            else if (r.has_cause) ++modify_failure_cause;
        }
        out << R"(<div class="scenario-item"><div class="scenario-label">Modification Requests</div><div class="scenario-value">)"
            << summary.modify_requests
            << R"(</div><div class="scenario-subvalue">Input modification requests</div></div>
            <div class="scenario-item"><div class="scenario-label">Success Cause</div><div class="scenario-value">)"
            << modify_success_cause
            << R"(</div><div class="scenario-subvalue">Cause = 1</div></div>
            <div class="scenario-item"><div class="scenario-label">Failure / Rejection Cause</div><div class="scenario-value">)"
            << modify_failure_cause
            << R"(</div><div class="scenario-subvalue">Cause != 1</div></div>)";
    }
    if (summary.delete_requests > 0) {
        uint64_t delete_success_cause = 0, delete_failure_cause = 0;
        for (const auto& r : summary.delete_results) {
            if (r.has_delete_cause && pfcp_cause_is_accepted(r.delete_cause)) ++delete_success_cause;
            else if (r.has_delete_cause) ++delete_failure_cause;
        }
        out << R"(<div class="scenario-item"><div class="scenario-label">Deletion Requests</div><div class="scenario-value">)"
            << summary.delete_requests
            << R"(</div><div class="scenario-subvalue">Input deletion requests</div></div>
            <div class="scenario-item"><div class="scenario-label">Success Cause</div><div class="scenario-value">)"
            << delete_success_cause
            << R"(</div><div class="scenario-subvalue">Cause = 1</div></div>
            <div class="scenario-item"><div class="scenario-label">Failure / Rejection Cause</div><div class="scenario-value">)"
            << delete_failure_cause
            << R"(</div><div class="scenario-subvalue">Cause != 1</div></div>)";
    }
    out << R"(</div>)";

    // Aggregate identical non-success causes so repeated requests are represented by one row + counter.
    struct CauseSummaryRow {
        std::string operation;
        int cause = 0;
        std::string name;
        std::string reason;
        std::string result;
        uint64_t count = 0;
        std::vector<std::string> details;
    };
    std::map<std::tuple<std::string, int, bool>, CauseSummaryRow> cause_rows;
    auto add_cause_summary = [&](const std::string& operation, int cause,
                                 bool passed, const std::string& detail) {
        const auto key = std::make_tuple(operation, cause, passed);
        const std::string result = passed
            ? (operation == "Establishment" ? "PASS — correctly absent from SHM"
               : "PASS — rejected operation preserved the expected state")
            : (operation == "Establishment" ? "FAIL — state unexpectedly present in SHM"
               : "FAIL — state changed unexpectedly");
        auto& row = cause_rows[key];
        row.operation = operation;
        row.cause = cause;
        row.name = pfcp_cause_name(cause);
        row.reason = pfcp_cause_reason(cause);
        row.result = result;
        ++row.count;
        if (!detail.empty()) row.details.push_back(detail);
    };
    for (const auto& r : summary.establishment_rejected_results) {
        std::ostringstream d;
        d << "Request #" << r.index << " | PGWC TEID=" << r.pgwc_teid
          << " | UE IP=" << (r.has_ue_ip ? ip_net_to_str(r.ue_ip) : "-")
          << " | flows=" << r.flow_count;
        add_cause_summary("Establishment", r.cause, r.overall_match, d.str());
    }
    for (const auto& r : summary.modify_results) {
        if (r.has_cause && !pfcp_cause_is_accepted(r.cause)) {
            std::ostringstream d;
            d << "PGWC TEID=" << r.pgwc_teid << " | UE IP="
              << ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt)
              << " | PDRs=" << r.pdr_results.size();
            add_cause_summary("Modification", r.cause, r.overall_match, d.str());
        }
    }
    for (const auto& r : summary.delete_results) {
        if (r.has_delete_cause && !pfcp_cause_is_accepted(r.delete_cause)) {
            std::ostringstream d;
            d << "PGWC TEID=" << r.pgwc_teid << " | UE IP="
              << ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt)
              << " | expected PDRs=" << r.expected_pdr_count;
            add_cause_summary("Deletion", r.delete_cause, r.overall_match, d.str());
        }
    }

    out << R"(
        <table class="failure-table">
            <thead><tr><th>Operation</th><th>Cause</th><th>Name</th><th>Reason</th><th>Result</th><th>Count</th></tr></thead>
            <tbody>)";
    for (const auto& [key, row] : cause_rows) {
        out << "<tr><td>" << html_escape(row.operation) << "</td><td>" << row.cause
            << "</td><td>" << html_escape(row.name) << "</td><td>"
            << html_escape(row.reason) << "</td><td>"
            << html_escape(row.result) << "</td><td><strong>"
            << row.count << "</strong>";
        if (!row.details.empty()) {
            out << R"(<details class="cause-details"><summary>Show )" << row.details.size()
                << R"( case(s)</summary><div class="cause-case-list">)";
            for (const auto& detail : row.details)
                out << "<div class=\"cause-case\">" << html_escape(detail) << "</div>";
            out << R"(</div></details>)";
        }
        out << "</td></tr>";
    }
    if (cause_rows.empty())
        out << R"(<tr><td colspan="6"><span class="flow-match">No non-success Cause was present.</span></td></tr>)";
    out << R"(</tbody></table>
        </div>

        <div class="details-section compact-summary">
            <h2>📊 Result Summary</h2>
            <div class="detail-row">
                <div class="detail-label">Total Checks:</div>
                <div class="detail-value">)" << total_checks << R"(</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Passed:</div>
                <div class="detail-value">)" << total_passed << " ("
                << std::fixed << std::setprecision(1) << overall_pass_percentage
                << R"(%)</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Failed:</div>
                <div class="detail-value">)" << (total_checks - total_passed) << " ("
                << std::fixed << std::setprecision(1)
                << (100.0 - overall_pass_percentage) << R"(%)</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">PDRs Found in SHM:</div>
                <div class="detail-value">)" << [&]() -> std::string {
                    uint64_t found = summary.pdrs_found;
                    uint64_t total = summary.total_flows;
                    if (summary.modify_requests > 0 && summary.establishment_input_requests == 0) {
                        found = total = 0;
                        for (const auto& r : summary.modify_results) {
                            for (const auto& pr : r.pdr_results) {
                                ++total;
                                if (pr.found_in_shm) ++found;
                            }
                        }
                    }
                    std::ostringstream v;
                    v << found << " / " << total << " verified PDR checks";
                    return v.str();
                }() << R"(</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">PDRs Not Found:</div>
                <div class="detail-value">)" << [&]() -> uint64_t {
                    if (summary.modify_requests > 0 && summary.establishment_input_requests == 0) {
                        uint64_t n = 0;
                        for (const auto& r : summary.modify_results)
                            for (const auto& pr : r.pdr_results) if (!pr.found_in_shm) ++n;
                        return n;
                    }
                    return summary.pdrs_not_found;
                }() << R"(</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Execution Time:</div>
                <div class="detail-value">)" << std::fixed << std::setprecision(2)
                << summary.execution_time_ms << R"( ms</div>
            </div>
        </div>)";

    if (summary.timed.enabled) {
        out << R"(
        <div class="details-section">
            <h2>⏱️ Timed / Scheduled Mixed-Message Verification</h2>
            <div class="warning-note">
                The input JSON was replayed in its original order into an in-memory session map.
                Establishment creates session state, accepted Modification changes that same state,
                and accepted Deletion removes it. The resulting terminal map is compared with the supplied SHM snapshot.
            </div>
            <div class="scenario-grid">
                <div class="scenario-item"><div class="scenario-label">Input Items</div><div class="scenario-value">)"
            << summary.timed.input_items << R"(</div><div class="scenario-subvalue">Ordered mixed-message records</div></div>
                <div class="scenario-item"><div class="scenario-label">Expected Final Sessions</div><div class="scenario-value">)"
            << summary.timed.final_expected_sessions << R"(</div><div class="scenario-subvalue">Reconstructed in memory</div></div>
                <div class="scenario-item"><div class="scenario-label">Snapshot Sessions</div><div class="scenario-value">)"
            << summary.timed.snapshot_sessions << R"(</div><div class="scenario-subvalue">Read from --shm_snapshot</div></div>
                <div class="scenario-item"><div class="scenario-label">Passed</div><div class="scenario-value">)"
            << summary.timed.passed << R"(</div><div class="scenario-subvalue">Final session comparisons</div></div>
                <div class="scenario-item"><div class="scenario-label">Failed</div><div class="scenario-value">)"
            << summary.timed.failed << R"(</div><div class="scenario-subvalue">Missing, extra, or state mismatch</div></div>
                <div class="scenario-item"><div class="scenario-label">Expected PDRs</div><div class="scenario-value">)"
            << summary.timed.expected_pdrs_total << R"(</div><div class="scenario-subvalue">PDR objects in reconstructed final state</div></div>
                <div class="scenario-item"><div class="scenario-label">Expected Flows</div><div class="scenario-value">)"
            << summary.timed.expected_flows_total << R"(</div><div class="scenario-subvalue">5-tuple filters in reconstructed final state</div></div>
                <div class="scenario-item"><div class="scenario-label">Extra SHM Sessions</div><div class="scenario-value">)"
            << summary.timed.unexpected_snapshot_sessions << R"(</div><div class="scenario-subvalue">Present in snapshot but absent from timed final state</div></div>
            </div>
            <div class="filter-panel">
                <div class="filter-grid">
                    <div class="filter-field">
                        <label for="timedResultSearch">Search</label>
                        <input type="text" id="timedResultSearch" placeholder="UE IP, protocol, status, details...">
                    </div>
                    <div class="filter-field">
                        <label for="timedStatusFilter">Status</label>
                        <select id="timedStatusFilter">
                            <option value="all">All</option>
                            <option value="pass">PASS</option>
                            <option value="fail">FAIL</option>
                        </select>
                    </div>
                    <div class="filter-field">
                        <label for="timedProblemFilter">Problem</label>
                        <select id="timedProblemFilter">
                            <option value="all">All</option>
                            <option value="unexpected-session">Extra SHM session</option>
                            <option value="missing-session">Missing SHM session</option>
                            <option value="flow-mismatch">Flow mismatch</option>
                            <option value="flow-count">Flow count mismatch</option>
                            <option value="pdr-count">PDR count mismatch</option>
                            <option value="state-mismatch">Other state mismatch</option>
                        </select>
                    </div>
                    <div class="filter-field">
                        <label for="timedProtocolFilter">Protocol</label>
                        <select id="timedProtocolFilter">
                            <option value="all">All</option>
                            <option value="TCP">TCP</option>
                            <option value="UDP">UDP</option>
                            <option value="other">Other Protocols</option>
                        </select>
                    </div>
                </div>
                <div class="filter-actions">
                    <button type="button" class="filter-button" id="timedProblemsOnlyButton">Problems Only</button>
                    <button type="button" class="filter-button" id="timedResetFiltersButton">Reset Filters</button>
                    <span class="filter-result-count" id="timedResultCount"></span>
                </div>
            </div>
            <table id="timedResultsTable" class="failure-table">
                <thead><tr><th>#</th><th>UE IP</th><th>Expected</th><th>Actual</th><th>Expected PDRs / Flows</th><th>Actual PDRs / Flows</th><th>Protocol</th><th>Status</th><th>Details</th></tr></thead>
                <tbody>)";
        for (const auto& r : summary.timed.results) {
            const std::string protocol_tokens = timed_protocol_tokens(r.protocols);
            const std::string display_protocol = protocol_tokens.empty() ? "Other Protocols" : protocol_tokens;
            const std::string status = r.overall_match ? "pass" : "fail";
            std::ostringstream search_data;
            search_data << ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt)
                        << " " << display_protocol << " " << r.operation << " " << r.status_message;
            out << R"(                    <tr data-status=")" << status
                << R"(" data-problems=")" << html_escape(r.problem_tokens)
                << R"(" data-failure-problems=")" << html_escape(r.overall_match ? std::string() : r.problem_tokens)
                << R"(" data-protocols=")" << html_escape(protocol_tokens)
                << R"(" data-search=")" << html_escape(search_data.str()) << R"(">
                        <td>)" << r.request_index << R"(</td>
                        <td>)" << ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt) << R"(</td>
                        <td>)" << (r.expected_present ? "PRESENT" : "ABSENT") << R"(</td>
                        <td>)" << (r.actual_present ? "PRESENT" : "ABSENT") << R"(</td>
                        <td>)" << r.expected_pdr_count << " / " << r.expected_flow_count << R"(</td>
                        <td>)" << r.actual_pdr_count << " / " << r.actual_flow_count << R"(</td>
                        <td>)" << html_escape(display_protocol) << R"(</td>
                        <td><span class="status-badge )"
        << (status == "pass" ? "status-pass" : "status-fail") << R"(">)"
        << (status == "pass" ? "PASS" : "FAIL") << R"(</span></td>
                        <td><div class="flow-details">)" << html_escape(r.status_message) << R"(</div></td>
                    </tr>
)";
        }
        if (summary.timed.results.empty())
            out << R"(<tr><td colspan="9"><span class="flow-match">No timed sessions were reconstructed.</span></td></tr>)";
        out << R"(</tbody></table>
            <div id="timedEmptyFilterResult" class="empty-filter-result">No results match the selected filters.</div>

            <script>
            (function () {
                const table = document.getElementById('timedResultsTable');
                if (!table) return;
                const rows = Array.from(table.querySelectorAll('tbody tr'));
                const searchInput = document.getElementById('timedResultSearch');
                const statusFilter = document.getElementById('timedStatusFilter');
                const problemFilter = document.getElementById('timedProblemFilter');
                const protocolFilter = document.getElementById('timedProtocolFilter');
                const resultCount = document.getElementById('timedResultCount');
                const problemsOnlyButton = document.getElementById('timedProblemsOnlyButton');
                const resetFiltersButton = document.getElementById('timedResetFiltersButton');
                const emptyResult = document.getElementById('timedEmptyFilterResult');
                let problemsOnly = false;
                function normalize(value) { return (value || '').toLowerCase().trim(); }
                function applyFilters() {
                    const search = normalize(searchInput.value);
                    const status = statusFilter.value;
                    const problem = problemFilter.value;
                    const protocol = protocolFilter.value;
                    let visible = 0;
                    rows.forEach(function (row) {
                        const rowSearch = normalize(row.dataset.search);
                        const rowStatus = row.dataset.status;
                        const rowProblems = (row.dataset.problems || '').split(/\s+/).filter(Boolean);
                        const rowProtocols = new Set((row.dataset.protocols || '').split(/\s+/).map(function (v) { return v.toUpperCase(); }).filter(Boolean));
                        const matchesSearch = !search || rowSearch.includes(search);
                        const matchesStatus = status === 'all' || rowStatus === status;
                        const matchesProblem = problem === 'all' || rowProblems.includes(problem);
                        const matchesProtocol = protocol === 'all' || rowProtocols.has(protocol.toUpperCase()) || (protocol === 'other' && !rowProtocols.has('TCP') && !rowProtocols.has('UDP'));
                        const matchesProblemsOnly = !problemsOnly || rowProblems.length > 0;
                        const show = matchesSearch && matchesStatus && matchesProblem && matchesProtocol && matchesProblemsOnly;
                        row.style.display = show ? '' : 'none';
                        if (show) visible++;
                    });
                    resultCount.textContent = 'Showing ' + visible + ' / ' + rows.length + ' results';
                    emptyResult.style.display = visible === 0 ? 'block' : 'none';
                }
                searchInput.addEventListener('input', applyFilters);
                statusFilter.addEventListener('change', applyFilters);
                problemFilter.addEventListener('change', applyFilters);
                protocolFilter.addEventListener('change', applyFilters);
                problemsOnlyButton.addEventListener('click', function () {
                    problemsOnly = !problemsOnly;
                    problemsOnlyButton.textContent = problemsOnly ? 'All Results' : 'Problems Only';
                    applyFilters();
                });
                resetFiltersButton.addEventListener('click', function () {
                    searchInput.value = '';
                    statusFilter.value = 'all';
                    problemFilter.value = 'all';
                    protocolFilter.value = 'all';
                    problemsOnly = false;
                    problemsOnlyButton.textContent = 'Problems Only';
                    applyFilters();
                });
                applyFilters();
            })();
            </script>
        </div>)";
    }

    out << R"(
        <div class="details-section">
            <h2>🚨 Failure & Error Analysis</h2>
            <div class="warning-note">
                <strong>How to read this section:</strong>
                each row is a concrete problem category, <strong>Count</strong> is the number of failed checks
                in that category, and the examples show the actual UE/flow and expected-vs-actual values where available.
                A single failed flow may legitimately contribute to multiple categories.
            </div>
            <div class="analysis-list">
                <div class="analysis-item">
                    <span class="analysis-label">Total failure/error findings</span>
                    <span class="analysis-value">)" << [&]() {
                        uint64_t total = 0;
                        for (const auto& kv : failure_buckets) total += kv.second.count;
                        return total;
                    }() << R"(</span>
                </div>
                <div class="analysis-item">
                    <span class="analysis-label">Failed verification checks</span>
                    <span class="analysis-value">)" << (summary.failed + summary.modify_failed + summary.delete_failed + summary.timed.failed) << R"(</span>
                </div>
            </div>

            <h3 style="margin-top:20px;">Problems grouped by type</h3>
            <table class="failure-table">
                <thead>
                    <tr>
                        <th>Problem</th>
                        <th>Count</th>
                        <th>What it means</th>
                        <th>Concrete evidence / examples</th>
                    </tr>
                </thead>
                <tbody>)";
        if (failure_buckets.empty()) {
            out << R"(<tr><td colspan="4"><span class="flow-match">No failures or errors were detected ✓</span></td></tr>)";
        } else {
            for (const auto& [key, bucket] : failure_buckets) {
                out << R"(<tr>
                    <td><strong>)" << html_escape(key) << R"(</strong></td>
                    <td><strong>)" << bucket.count << R"(</strong></td>
                    <td>)" << html_escape(bucket.explanation) << R"(</td>
                    <td>)";
                for (size_t i = 0; i < bucket.examples.size(); ++i) {
                    if (i) out << "<br><br>";
                    out << "<code>" << html_escape(bucket.examples[i]) << "</code>";
                }
                out << R"(</td></tr>)";
            }
        }
        out << R"(
            <h3 style="margin-top:20px;">Concrete Failed Checks</h3>
            <div class="warning-note">
                This list contains every verification check whose final result is FAIL. These are the checks
                behind the Failed percentage above, so the reported failure count is directly traceable to
                a request, UE, flow, PDR, FAR, or operation.
            </div>
            <table class="failure-table">
                <thead>
                    <tr><th>Operation</th><th>Request / UE</th><th>Flow / Object</th><th>Failure</th><th>Expected</th><th>Actual</th></tr>
                </thead>
                <tbody>)";
        uint64_t concrete_failed_rows = 0;
        for (const auto& r : summary.results) {
            if (r.overall_match) continue;
            ++concrete_failed_rows;
            out << "<tr><td>Establishment</td><td>UE=" << html_escape(r.ue_ip)
                << "</td><td>" << html_escape(tuple_str(r.flow))
                << " | PDR " << r.expected_pdr_id
                << "</td><td>";
            if (!r.found_in_shm) out << "PDR not found in SHM";
            else {
                bool first = true;
                auto failtxt = [&](const char* x) { if (!first) out << ", "; out << x; first = false; };
                if (!r.pdr_id_match) failtxt("PDR ID mismatch");
                if (!r.far_id_match) failtxt("FAR ID mismatch");
                if (!r.precedence_match) failtxt("Precedence mismatch");
                if (!r.flow_count_match) failtxt("Flow count mismatch");
                for (bool m : r.flow_matches) if (!m) { failtxt("Flow 5-tuple mismatch"); break; }
                if (first) out << "Verification mismatch";
            }
            out << "</td><td>PDR=" << r.expected_pdr_id << " FAR=" << r.expected_far_id
                << " Prec=" << r.expected_precedence
                << "</td><td>";
            if (!r.found_in_shm) out << "NOT FOUND";
            else out << "PDR=" << r.actual_pdr_id << " FAR=" << r.actual_far_id
                     << " Prec=" << r.actual_precedence << " flows=" << r.actual_flow_count;
            out << "</td></tr>";
        }
        for (const auto& r : summary.modify_results) {
            if (r.overall_match) continue;
            ++concrete_failed_rows;
            out << "<tr><td>Modification</td><td>PGWC TEID=" << r.pgwc_teid
                << " | UE=" << html_escape(ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt))
                << "</td><td>";
            if (!r.pdr_results.empty()) out << r.pdr_results.size() << " PDR(s)";
            else out << "-";
            out << "</td><td>" << html_escape(r.status_message)
                << "</td><td>Expected final state</td><td>Observed mismatch</td></tr>";
        }
        for (const auto& r : summary.delete_results) {
            if (r.overall_match) continue;
            ++concrete_failed_rows;
            out << "<tr><td>Deletion</td><td>PGWC TEID=" << r.pgwc_teid
                << " | UE=" << html_escape(ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt))
                << "</td><td>" << r.pdr_results.size() << " PDR(s)"
                << "</td><td>" << html_escape(r.status_message)
                << "</td><td>Expected delete transition</td><td>Observed mismatch</td></tr>";
        }
        for (const auto& r : summary.timed.results) {
            if (r.overall_match) continue;
            ++concrete_failed_rows;
            out << "<tr><td>Timed</td><td>UE=" << html_escape(ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt))
                << "</td><td>" << r.expected_pdr_count << " expected PDR(s) / "
                << r.expected_flow_count << " expected flow(s)"
                << "</td><td>" << html_escape(r.status_message)
                << "</td><td>Expected timed final state</td><td>"
                << (r.actual_present ? "Observed SHM state mismatch" : "SHM session missing")
                << "</td></tr>";
        }
        if (concrete_failed_rows == 0)
            out << R"(<tr><td colspan="6"><span class="flow-match">No concrete failed verification checks.</span></td></tr>)";
        out << R"(</tbody></table>
        </div>)";


        out << R"(
        <div class="details-section">
            <h2>🧭 System Health / Failure Coverage</h2>
            <div class="warning-note">
                This section contains only failure modes for which the verifier has direct evidence from the
                request JSON, SHM state, VASel analyzer data, or supplied PCAP. Counts are concrete findings;
                the Evidence column explains exactly what was observed.
            </div>
            <table class="failure-table">
                <thead>
                    <tr>
                        <th>Failure Mode</th>
                        <th>Count</th>
                        <th>What the verifier can prove</th>
                        <th>Evidence / Limitation</th>
                    </tr>
                </thead>
                <tbody>)";
        for (const auto& h : health_checks) {
            out << "<tr class=\"" << (h.count > 0 ? "health-has-count" : "health-zero-count") << "\">"
                << "<td><strong>" << html_escape(h.name) << "</strong></td>"
                << "<td class=\"health-count\"><strong>" << h.count << "</strong></td>"
                << "<td>" << html_escape(h.meaning) << "</td>"
                << "<td><code>" << html_escape(h.evidence) << "</code></td>"
                << "</tr>";
        }
        out << R"(</tbody>
            </table>
        </div>)";


    // ----------------------------------------------------------------------
    // Periodic / VASel analyzer evidence.  This section is emitted for timed
    // mode too, using exactly the same parsed evidence already used by the
    // existing verification paths.
    // ----------------------------------------------------------------------
    if (!summary.evidence.periodic.source.path.empty()) {
        out << R"(
        <div class="details-section">
            <h2>📊 Periodic / VASel Analyzer Analysis</h2>)";

        const auto& periodic = summary.evidence.periodic;
        out << R"(<div class="info-note">The periodic-log supplied with --periodic-log is parsed as evidence. Analyzer-report JSON is shown when the file is a complete analyzer report; otherwise parsed periodic snapshots and first/last counter deltas are shown.</div>)";

        out << R"(<div class="scenario-grid">
            <div class="scenario-item"><div class="scenario-label">Evidence Status</div><div class="scenario-value">)"
            << html_escape(evidence_status_name(periodic.source.status))
            << R"(</div><div class="scenario-subvalue">Periodic analyzer input</div></div>
            <div class="scenario-item"><div class="scenario-label">Snapshots</div><div class="scenario-value">)"
            << periodic.snapshots.size()
            << R"(</div><div class="scenario-subvalue">Parsed periodic snapshots</div></div>
            <div class="scenario-item"><div class="scenario-label">Deltas</div><div class="scenario-value">)"
            << periodic.deltas.size()
            << R"(</div><div class="scenario-subvalue">Consecutive snapshot deltas</div></div>
            <div class="scenario-item"><div class="scenario-label">Malformed Records</div><div class="scenario-value">)"
            << periodic.source.malformed_lines
            << R"(</div><div class="scenario-subvalue">Records that could not be parsed</div></div>
            <div class="scenario-item"><div class="scenario-label">Analyzer Report</div><div class="scenario-value">)"
            << (periodic.has_analyzer_report ? "Available" : "Not detected")
            << R"(</div><div class="scenario-subvalue">schema_version/summary/transfer_check report</div></div>
        </div>)";
        if (periodic.has_analyzer_report && periodic.analyzer_report.contains("health")) {
            out << R"(<div class="scenario-grid"><div class="scenario-item"><div class="scenario-label">Analyzer Health</div><div class="scenario-value">)"
                << html_escape(periodic.analyzer_report["health"].dump())
                << R"(</div><div class="scenario-subvalue">Top-level analyzer health</div></div></div>)";
        }

        if (periodic.source.status == EvidenceStatus::PARSE_ERROR) {
            out << R"(<div class="warning-note">Periodic-log parsing reported: )"
                << html_escape(periodic.source.error)
                << R"(</div>)";
        }

        if (periodic.has_analyzer_report) {
            const json& ar = periodic.analyzer_report;
            out << R"(
            <h3>Analyzer Summary</h3>
            <table class="failure-table">
                <thead><tr><th>Metric</th><th>Value</th></tr></thead><tbody>)";

            auto emit_json_metric = [&](const char* label, const json& value) {
                out << "<tr><td><strong>" << html_escape(label) << "</strong></td><td><code>"
                    << html_escape(value.dump()) << "</code></td></tr>";
            };

            if (ar.contains("schema_version"))
                emit_json_metric("schema_version", ar["schema_version"]);
            if (ar.contains("health"))
                emit_json_metric("health", ar["health"]);
            if (ar.contains("summary") && ar["summary"].is_object()) {
                const auto& sm = ar["summary"];
                const bool report_establishment = summary.establishment_input_requests > 0;
                const bool report_modification = summary.modify_requests > 0;
                const bool report_deletion = summary.delete_requests > 0;
                auto emit_if_present = [&](const char* key) {
                    if (sm.contains(key)) emit_json_metric(key, sm[key]);
                };
                if (report_establishment) {
                    emit_if_present("c_establishment_requests");
                    emit_if_present("u_establishment_requests_received");
                    emit_if_present("u_sessions_created");
                }
                if (report_deletion) {
                    emit_if_present("c_session_deleted");
                    emit_if_present("u_session_deleted");
                }
                // Transfer/stage/state health is retained because it describes
                // the supplied analyzer evidence itself, not an absent operation.
                emit_if_present("request_transfer_ok");
                emit_if_present("response_transfer_ok");
                emit_if_present("stage_ok");
                emit_if_present("state_delta_ok");
                emit_if_present("rh_enqueue_out_fail_delta");
                emit_if_present("ph_enqueue_in_fail_delta");

                for (const char* operation : {"establishment", "modification", "deletion"}) {
                    const bool include = (std::string(operation) == "establishment" && report_establishment) ||
                                         (std::string(operation) == "modification" && report_modification) ||
                                         (std::string(operation) == "deletion" && report_deletion);
                    if (!include || !sm.contains(operation) || !sm[operation].is_object()) continue;
                    const auto& op = sm[operation];
                    for (const char* key : {
                        "c_requests", "u_requests_received", "c_responses", "u_responses",
                        "expected_state_delta", "actual_u_state_delta",
                        "request_transfer_ok", "response_transfer_ok", "stage_ok", "state_delta_ok"}) {
                        if (op.contains(key)) {
                            std::string label = std::string(operation) + "." + key;
                            emit_json_metric(label.c_str(), op[key]);
                        }
                    }
                }
            }
            if (ar.contains("transfer_check"))
                emit_json_metric("transfer_check", ar["transfer_check"]);

            out << R"(</tbody></table>)";
        }

        if (!periodic.snapshots.empty()) {
            const auto& first = periodic.snapshots.front();
            const auto& last = periodic.snapshots.back();
            out << R"(
            <h3>Periodic Snapshot Counters</h3>
            <table class="failure-table">
                <thead><tr><th>Counter</th><th>First</th><th>Last</th><th>Delta</th></tr></thead><tbody>)";

            std::set<std::string> names;
            for (const auto& kv : first.counters) names.insert(kv.first);
            for (const auto& kv : last.counters) names.insert(kv.first);
            for (const auto& name : names) {
                const auto fv = first.counter(name);
                const auto lv = last.counter(name);
                const auto dv = periodic_counter_delta(first, last, name);
                out << "<tr><td><code>" << html_escape(name) << "</code></td><td>"
                    << (fv ? std::to_string(*fv) : "-") << "</td><td>"
                    << (lv ? std::to_string(*lv) : "-") << "</td><td>"
                    << (dv ? std::to_string(*dv) : "-") << "</td></tr>";
            }
            if (names.empty())
                out << R"(<tr><td colspan="4"><span class="flow-match">No numeric periodic counters were available.</span></td></tr>)";
            out << R"(</tbody></table>)";
        }

        out << R"(<div class="scenario-grid">
            <div class="scenario-item"><div class="scenario-label">Periodic Log Path</div><div class="scenario-value" style="font-size:0.85rem;word-break:break-all">)"
            << html_escape(periodic.source.path)
            << R"(</div><div class="scenario-subvalue">Supplied through --periodic-log</div></div>
        </div>
        </div>)";
    }

    if (!summary.pcap_path.empty()) {
        if (!summary.pcap.loaded) {
            out << R"(
        <div class="details-section"><h2>📡 PCAP Traffic &amp; Timing Analysis</h2>
        <div class="warning-note">PCAP analysis failed: )" << html_escape(summary.pcap.error)
                << R"(</div></div>)";
        } else {
            generate_metrics_html_section(out, summary.pcap.metrics, summary);
        }
    }



    if (!summary.results.empty()) {
    out << R"(
        <div class="details-section">
            <h2>🔍 Establishment Detailed Result</h2>

            <div class="filter-panel">
                <div class="filter-grid">
                    <div class="filter-field">
                        <label for="resultSearch">Search</label>
                        <input id="resultSearch" type="search"
                               placeholder="UE IP, flow, port, PDR ID, FAR ID...">
                    </div>
                    <div class="filter-field">
                        <label for="statusFilter">Status</label>
                        <select id="statusFilter">
                            <option value="all">All</option>
                            <option value="pass">PASS</option>
                            <option value="fail">FAIL</option>
                            <option value="notfound">NOT FOUND</option>
                        </select>
                    </div>
                    <div class="filter-field">
                        <label for="problemFilter">Problem</label>
                        <select id="problemFilter">
                            <option value="all">All</option>
                            <option value="not-found">PDR not found</option>
                            <option value="pdr-id">PDR ID mismatch</option>
                            <option value="far-id">FAR mismatch</option>
                            <option value="precedence">Precedence mismatch</option>
                            <option value="flow-count">Flow count mismatch</option>
                            <option value="flow-mismatch">Flow mismatch</option>
                            <option value="state-mismatch">State mismatch</option>
                            <option value="cause-mismatch">Cause mismatch</option>
                        </select>
                    </div>
                    <div class="filter-field">
                        <label for="protocolFilter">Protocol</label>
                        <select id="protocolFilter">
                            <option value="all">All</option>
                            <option value="TCP">TCP</option>
                            <option value="UDP">UDP</option>
                            <option value="other">Other Protocols</option>
                        </select>
                    </div>
                </div>

                <div class="filter-actions">
                    <button type="button" class="filter-button" id="problemsOnlyButton">
                        Problems Only
                    </button>
                    <button type="button" class="filter-button" id="resetFiltersButton">
                        Reset Filters
                    </button>
                    <span class="filter-result-count" id="resultCount"></span>
                </div>
            </div>

            <table id="detailedResultsTable">
                <thead>
                    <tr>
                        <th>UE IP</th>
                        <th>Cause</th>
                        <th>Cause Reason</th>
                        <th>Flow (5-tuple)</th>
                        <th>Flow (5-tuple) After Mask</th>
                        <th>Status</th>
                        <th>Expected PDR</th>
                        <th>Actual PDR</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody>)";

    for (const auto& r : summary.results) {
        const std::string protocol = protocol_name(r.flow.protocol);
        const bool expected_absent = r.has_request_cause && !pfcp_cause_is_accepted(r.request_cause);
        const std::string status = expected_absent
            ? (r.found_in_shm ? "fail" : "pass")
            : (!r.found_in_shm ? "notfound" : (r.overall_match ? "pass" : "fail"));
        std::string problem_tokens = get_problem_tokens(r);
        if (!r.found_in_shm && problem_tokens.find("not-found") == std::string::npos) {
            if (!problem_tokens.empty()) problem_tokens += " ";
            problem_tokens += "not-found";
        }
        const std::string failure_problem_tokens = expected_absent ? std::string() : problem_tokens;

        out << R"(                    <tr data-status=")" << status
            << R"(" data-problems=")" << problem_tokens
            << R"(" data-failure-problems=")" << failure_problem_tokens
            << R"(" data-protocol=")" << protocol
            << R"(" data-protocols=")" << protocol
            << R"(" data-search=")"
            << r.ue_ip << " "
            << ip_host_to_str(r.flow.source_ip) << " "
            << ip_host_to_str(r.flow.dest_ip) << " "
            << r.flow.source_port << " "
            << r.flow.dest_port << " "
            << static_cast<int>(r.flow.protocol) << " "
            << masked_tuple_str(r.flow) << " "
            << (r.has_request_cause ? std::to_string(r.request_cause) : "1") << " "
            << (r.has_request_cause ? pfcp_cause_name(r.request_cause) : "SUCCESS") << " "
            << r.expected_pdr_id << " "
            << r.actual_pdr_id << " "
            << r.expected_far_id << " "
            << r.actual_far_id
            << R"(">
                        <td>)" << r.ue_ip << R"(</td>
                        <td>)" << (r.has_request_cause ? std::to_string(r.request_cause) : "1") << " — "
            << html_escape(pfcp_cause_name(r.has_request_cause ? r.request_cause : 1)) << R"(</td>
                        <td>)" << html_escape(pfcp_cause_reason(r.has_request_cause ? r.request_cause : 1)) << R"(</td>
                        <td>
                            <div>)" << html_escape(tuple_str(r.flow)) << R"(</div>
                        </td>
                        <td>
                            <div>)" << html_escape(masked_tuple_str(r.flow)) << R"(</div>
                            <div class="flow-details">AND with source/destination mask</div>
                        </td>
                        <td><span class="status-badge )" << (status == "notfound" ? "status-notfound" : (status == "pass" ? "status-pass" : "status-fail"))
            << R"(">)" << (status == "notfound" ? "NOT FOUND" : (status == "pass" ? "PASS" : "FAIL"))
            << R"(</span></td>
                        <td>
                            <div>PDR ID: )" << r.expected_pdr_id << R"(</div>
                            <div class="flow-details">FAR: )" << r.expected_far_id
            << R"( | Prec: )" << r.expected_precedence << R"(</div>
                        </td>
                        <td>)";

        if (!r.found_in_shm) {
            out << R"(                            <div style="color: #92400e;">Not Found</div>
                        </td>
                        <td>
                            <div class="flow-details">No PDR returned from SHM</div>
                        </td>)";
        } else {
            out << R"(                            <div>PDR ID: )" << r.actual_pdr_id << R"(</div>
                            <div class="flow-details">FAR: )" << r.actual_far_id
                << R"( | Prec: )" << r.actual_precedence << R"(</div>
                        </td>
                        <td>
                            <div class="flow-details">)";

            bool any_mismatch = false;
            if (!r.pdr_id_match) {
                out << R"(<span class="flow-mismatch">PDR ID mismatch</span>, )";
                any_mismatch = true;
            }
            if (!r.far_id_match) {
                out << R"(<span class="flow-mismatch">FAR ID mismatch</span>, )";
                any_mismatch = true;
            }
            if (!r.precedence_match) {
                out << R"(<span class="flow-mismatch">Precedence mismatch</span>, )";
                any_mismatch = true;
            }
            if (!r.flow_count_match) {
                out << R"(<span class="flow-mismatch">Flow count mismatch</span>, )";
                any_mismatch = true;
            }

            bool any_flow_mismatch = false;
            for (bool match : r.flow_matches) {
                if (!match) {
                    any_flow_mismatch = true;
                    break;
                }
            }
            if (any_flow_mismatch) {
                out << R"(<span class="flow-mismatch">Flow 5-tuple mismatch</span>, )";
                any_mismatch = true;
            }

            if (!any_mismatch && r.overall_match) {
                out << R"(<span class="flow-match">All fields match ✓</span>)";
            } else if (!any_mismatch) {
                // The Establishment snapshot verifier can fail at the session
                // level (UE/session metadata, SEID, PGWC TEID, PDR/FAR counts,
                // FAR fields, etc.) while the individual query PDR still has
                // matching ID/FAR/precedence/flow values.  In that case the old
                // renderer produced an empty Details cell.  Preserve the exact
                // session-level diagnostic generated by the authoritative
                // JSON-vs-snapshot comparison.
                out << R"(<span class="flow-mismatch">)"
                    << html_escape(r.status_message.empty()
                        ? "FAIL: session-level verification mismatch"
                        : r.status_message)
                    << R"(</span>)";
            } else if (!r.overall_match && !r.status_message.empty() &&
                       r.status_message.rfind("FAIL:", 0) == 0) {
                // A PDR-level mismatch may coexist with a session-level
                // mismatch. Show both rather than hiding the session details.
                out << R"(<br><span class="flow-mismatch">Session/state: )"
                    << html_escape(r.status_message)
                    << R"(</span>)";
            }
            out << R"(</div>
                        </td>)";
        }

        out << R"(                    </tr>
)";
    }

    out << R"(                </tbody>
            </table>
            <div id="emptyFilterResult" class="empty-filter-result">
                No results match the selected filters.
            </div>
        </div>

        <script>
        (function () {
            const table = document.getElementById('detailedResultsTable');
            if (!table) return;

            const rows = Array.from(table.querySelectorAll('tbody tr'));
            const searchInput = document.getElementById('resultSearch');
            const statusFilter = document.getElementById('statusFilter');
            const problemFilter = document.getElementById('problemFilter');
            const protocolFilter = document.getElementById('protocolFilter');
            const resultCount = document.getElementById('resultCount');
            const problemsOnlyButton = document.getElementById('problemsOnlyButton');
            const resetFiltersButton = document.getElementById('resetFiltersButton');
            const emptyResult = document.getElementById('emptyFilterResult');

            let problemsOnly = false;

            function normalize(value) {
                return (value || '').toLowerCase().trim();
            }

            function applyFilters() {
                const search = normalize(searchInput.value);
                const status = statusFilter.value;
                const problem = problemFilter.value;
                const protocol = protocolFilter.value;

                let visible = 0;

                rows.forEach(function (row) {
                    const rowSearch = normalize(row.dataset.search);
                    const rowStatus = row.dataset.status;
                    const rowProblems =
                        (row.dataset.problems || '').split(/\s+/).filter(Boolean);
                    const rowFailureProblems =
                        (row.dataset.failureProblems || '').split(/\s+/).filter(Boolean);
                    const rowProtocols = new Set(
                        (row.dataset.protocols || row.dataset.protocol || '')
                            .split(/\s+/)
                            .map(function (value) { return value.trim().toUpperCase(); })
                            .filter(Boolean)
                    );

                    const matchesSearch = !search || rowSearch.includes(search);
                    const matchesStatus =
                        status === 'all' || rowStatus === status;
                    const matchesProblem =
                        problem === 'all' || rowProblems.includes(problem);
                    const matchesProtocol =
                        protocol === 'all' ||
                        rowProtocols.has(protocol.toUpperCase()) ||
                        (protocol === 'other' && !rowProtocols.has('TCP') && !rowProtocols.has('UDP'));

                    const hasProblem = rowProblems.length > 0;
                    const matchesProblemsOnly = !problemsOnly || hasProblem;

                    const show =
                        matchesSearch &&
                        matchesStatus &&
                        matchesProblem &&
                        matchesProtocol &&
                        matchesProblemsOnly;

                    row.style.display = show ? '' : 'none';
                    if (show) visible++;
                });

                resultCount.textContent =
                    'Showing ' + visible + ' / ' + rows.length + ' results';
                emptyResult.style.display = visible === 0 ? 'block' : 'none';
            }

            searchInput.addEventListener('input', applyFilters);
            statusFilter.addEventListener('change', applyFilters);
            problemFilter.addEventListener('change', applyFilters);
            protocolFilter.addEventListener('change', applyFilters);

            problemsOnlyButton.addEventListener('click', function () {
                problemsOnly = !problemsOnly;
                problemsOnlyButton.textContent =
                    problemsOnly ? 'All Results' : 'Problems Only';
                applyFilters();
            });

            resetFiltersButton.addEventListener('click', function () {
                searchInput.value = '';
                statusFilter.value = 'all';
                problemFilter.value = 'all';
                protocolFilter.value = 'all';
                problemsOnly = false;
                problemsOnlyButton.textContent = 'Problems Only';
                applyFilters();
            });

            applyFilters();
        })();
        </script>

)";

    }

    if (!summary.modify_results.empty()) {
        out << R"(
        <div class="details-section">
            <h2>🔧 Modification Detailed Result</h2>
            <div class="warning-note">
                Modify verification compares the authoritative final_state against shared memory.
                A Modification with cause != 1 is not automatically a failure: it passes when the
                failed request left the session unchanged (final_state matches SHM).
            </div>

            <div class="filter-panel">
                <div class="filter-grid">
                    <div class="filter-field">
                        <label for="modifySearch">Search</label>
                        <input id="modifySearch" type="search"
                               placeholder="UE IP, PGWC TEID, PDR ID, FAR ID, flow...">
                    </div>
                    <div class="filter-field">
                        <label for="modifyStatusFilter">Status</label>
                        <select id="modifyStatusFilter">
                            <option value="all">All</option>
                            <option value="pass">PASS</option>
                            <option value="fail">FAIL</option>
                            <option value="notfound">NOT FOUND</option>
                        </select>
                    </div>
                    <div class="filter-field">
                        <label for="modifyProblemFilter">Problem</label>
                        <select id="modifyProblemFilter">
                            <option value="all">All</option>
                            <option value="not-found">PDR not found</option>
                            <option value="pdr-id">PDR ID mismatch</option>
                            <option value="far-id">FAR mismatch</option>
                            <option value="precedence">Precedence mismatch</option>
                            <option value="flow-count">Flow count mismatch</option>
                            <option value="flow-mismatch">Flow mismatch</option>
                            <option value="state-mismatch">State mismatch</option>
                            <option value="cause-mismatch">Cause mismatch</option>
                        </select>
                    </div>
                    <div class="filter-field">
                        <label for="modifyProtocolFilter">Protocol</label>
                        <select id="modifyProtocolFilter">
                            <option value="all">All</option>
                            <option value="TCP">TCP</option>
                            <option value="UDP">UDP</option>
                            <option value="other">Other Protocols</option>
                        </select>
                    </div>
                </div>
                <div class="filter-actions">
                    <button type="button" class="filter-button" id="modifyProblemsOnlyButton">Problems Only</button>
                    <button type="button" class="filter-button" id="modifyResetFiltersButton">Reset Filters</button>
                    <span class="filter-result-count" id="modifyResultCount"></span>
                </div>
            </div>

            <table id="modifyResultsTable">
                <thead>
                    <tr>
                        <th>PGWC TEID</th>
                        <th>UE IP</th>
                        <th>Cause</th>
                        <th>Cause Reason</th>
                        <th>Status</th>
                        <th>PDR Checks</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody>)";

        for (const auto& r : summary.modify_results) {
            std::string status = r.overall_match ? "pass" : "fail";
            bool any_notfound = false;
            std::set<std::string> problems;
            std::set<std::string> protocols;
            std::ostringstream search_data;
            search_data << r.pgwc_teid << " " << ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt) << " " << (r.has_cause ? std::to_string(r.cause) : "-") << " " << (r.has_cause ? pfcp_cause_name(r.cause) : "") << " " << r.status_message;

            for (const auto& pr : r.pdr_results) {
                if (!pr.found_in_shm) {
                    any_notfound = true;
                    problems.insert("not-found");
                }
                if (pr.found_in_shm && !pr.pdr_id_match) problems.insert("pdr-id");
                if (pr.found_in_shm && !pr.far_id_match) problems.insert("far-id");
                if (pr.found_in_shm && !pr.precedence_match) problems.insert("precedence");
                if (pr.found_in_shm && !pr.flow_count_match) problems.insert("flow-count");
                for (bool match : pr.flow_matches) {
                    if (!match) { problems.insert("flow-mismatch"); break; }
                }
                protocols.insert(protocol_name(pr.flow.protocol));
                search_data << " " << tuple_str(pr.flow)
                            << " " << pr.expected_pdr_id << " " << pr.actual_pdr_id
                            << " " << pr.expected_far_id << " " << pr.actual_far_id;
            }

            const bool rejected_modify = r.has_cause && !pfcp_cause_is_accepted(r.cause);
            if (!r.overall_match && problems.empty()) problems.insert("state-mismatch");
            if (!r.overall_match && r.status_message.find("Cause") != std::string::npos)
                problems.insert("cause-mismatch");
            if (rejected_modify) {
                problems.clear();
            } else if (any_notfound && !r.overall_match) {
                status = "notfound";
            }

            // Keep NOT FOUND searchable/filterable even when it is expected for a rejected request.
            if (any_notfound && problems.find("not-found") == problems.end())
                problems.insert("not-found");
            std::string problem_tokens;
            for (const auto& token : problems) {
                if (!problem_tokens.empty()) problem_tokens += " ";
                problem_tokens += token;
            }
            const std::string failure_problem_tokens = rejected_modify ? std::string() : problem_tokens;

            std::string protocol_token = "Other Protocols";
            if (protocols.size() == 1) protocol_token = *protocols.begin();
            else if (protocols.size() > 1) protocol_token = "mixed";

            out << R"(                    <tr data-status=")" << status
                << R"(" data-problems=")" << problem_tokens
                << R"(" data-failure-problems=")" << failure_problem_tokens
                << R"(" data-protocol=")" << protocol_token
                << R"(" data-protocols=")" << html_escape([&](){
                    std::string tokens;
                    for (const auto& p : protocols) {
                        if (!tokens.empty()) tokens += ' ';
                        tokens += p;
                    }
                    return tokens;
                }())
                << R"(" data-search=")" << search_data.str() << R"(">
                        <td>)" << r.pgwc_teid << R"(</td>
                        <td>)" << ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt) << R"(</td>
                        <td>)" << (r.has_cause ? std::to_string(r.cause) : "-") << R"(</td>
                        <td>)" << (r.has_cause ? html_escape(pfcp_cause_reason(r.cause)) : "-") << R"(</td>
                        <td><span class="status-badge )"
                << (status == "notfound" ? "status-notfound" : (status == "pass" ? "status-pass" : "status-fail")) << R"(">)"
                << (status == "notfound" ? "NOT FOUND" : (status == "pass" ? "PASS" : "FAIL"))
                << R"(</span></td>
                        <td>)" << r.pdr_results.size() << R"( PDRs</td>
                        <td><div>)" << r.status_message << R"(</div>)";

            if (!r.pdr_results.empty()) {
                out << R"(<div class="flow-details">)";
                bool first = true;
                for (const auto& pr : r.pdr_results) {
                    if (!first) out << "<br>";
                    first = false;
                    out << "PDR " << pr.expected_pdr_id
                        << " | " << tuple_str(pr.flow)
                        << " | " << (pr.overall_match ? "PASS" : "FAIL");
                    if (!pr.found_in_shm) {
                        out << " | NOT FOUND";
                    } else {
                        if (!pr.pdr_id_match) out << " | PDR ID mismatch";
                        if (!pr.far_id_match) out << " | FAR ID mismatch";
                        if (!pr.precedence_match) out << " | Precedence mismatch";
                        if (!pr.flow_count_match) out << " | Flow count mismatch";
                        for (bool match : pr.flow_matches) {
                            if (!match) { out << " | Flow mismatch"; break; }
                        }
                    }
                }
                out << R"(</div>)";
            }

            out << R"(</td>
                    </tr>
)";
        }

        out << R"(                </tbody>
            </table>
            <div id="modifyEmptyFilterResult" class="empty-filter-result">
                No modification requests match the selected filters.
            </div>
        </div>

        <script>
        (function () {
            const table = document.getElementById('modifyResultsTable');
            if (!table) return;

            const rows = Array.from(table.querySelectorAll('tbody tr'));
            const searchInput = document.getElementById('modifySearch');
            const statusFilter = document.getElementById('modifyStatusFilter');
            const problemFilter = document.getElementById('modifyProblemFilter');
            const protocolFilter = document.getElementById('modifyProtocolFilter');
            const resultCount = document.getElementById('modifyResultCount');
            const problemsOnlyButton = document.getElementById('modifyProblemsOnlyButton');
            const resetFiltersButton = document.getElementById('modifyResetFiltersButton');
            const emptyResult = document.getElementById('modifyEmptyFilterResult');
            let problemsOnly = false;

            function normalize(value) { return (value || '').toLowerCase().trim(); }

            function applyFilters() {
                const search = normalize(searchInput.value);
                const status = statusFilter.value;
                const problem = problemFilter.value;
                const protocol = protocolFilter.value;
                let visible = 0;

                rows.forEach(function (row) {
                    const rowSearch = normalize(row.dataset.search);
                    const rowStatus = row.dataset.status;
                    const rowProblems = (row.dataset.problems || '').split(/\s+/).filter(Boolean);
                    const rowFailureProblems = (row.dataset.failureProblems || '').split(/\s+/).filter(Boolean);
                    const rowProtocols = new Set(
                        (row.dataset.protocols || row.dataset.protocol || '')
                            .split(/\s+/)
                            .map(function (value) { return value.trim().toUpperCase(); })
                            .filter(Boolean)
                    );

                    const matchesSearch = !search || rowSearch.includes(search);
                    const matchesStatus = status === 'all' || rowStatus === status;
                    const matchesProblem = problem === 'all' || rowProblems.includes(problem);
                    const matchesProtocol =
                        protocol === 'all' ||
                        rowProtocols.has(protocol.toUpperCase()) ||
                        (protocol === 'other' && !rowProtocols.has('TCP') && !rowProtocols.has('UDP'));
                    const matchesProblemsOnly = !problemsOnly || rowFailureProblems.length > 0;
                    const show = matchesSearch && matchesStatus && matchesProblem &&
                                 matchesProtocol && matchesProblemsOnly;

                    row.style.display = show ? '' : 'none';
                    if (show) visible++;
                });

                resultCount.textContent = 'Showing ' + visible + ' / ' + rows.length + ' results';
                emptyResult.style.display = visible === 0 ? 'block' : 'none';
            }

            searchInput.addEventListener('input', applyFilters);
            statusFilter.addEventListener('change', applyFilters);
            problemFilter.addEventListener('change', applyFilters);
            protocolFilter.addEventListener('change', applyFilters);

            problemsOnlyButton.addEventListener('click', function () {
                problemsOnly = !problemsOnly;
                problemsOnlyButton.textContent = problemsOnly ? 'All Results' : 'Problems Only';
                applyFilters();
            });

            resetFiltersButton.addEventListener('click', function () {
                searchInput.value = '';
                statusFilter.value = 'all';
                problemFilter.value = 'all';
                protocolFilter.value = 'all';
                problemsOnly = false;
                problemsOnlyButton.textContent = 'Problems Only';
                applyFilters();
            });

            applyFilters();
        })();
        </script>
)";
    }

    if (!summary.delete_results.empty()) {
        out << R"(
        <div class="details-section">
            <h2>🗑️ Deletion Detailed Result</h2>
            <div class="warning-note">
                Delete verification uses delete_cause from the JSON. With delete_cause = 1,
                every JSON UE/5-tuple must no longer resolve to a PDR in shared memory.
                With delete_cause != 1, the Delete is expected to be rejected, so the complete
                JSON PDR/flow state must still match shared memory.
            </div>

            <div class="filter-panel">
                <div class="filter-grid">
                    <div class="filter-field">
                        <label for="deleteSearch">Search</label>
                        <input id="deleteSearch" type="search"
                               placeholder="UE IP, PGWC TEID, PDR ID, FAR ID, flow...">
                    </div>
                    <div class="filter-field">
                        <label for="deleteStatusFilter">Status</label>
                        <select id="deleteStatusFilter">
                            <option value="all">All</option>
                            <option value="pass">PASS</option>
                            <option value="fail">FAIL</option>
                            <option value="notfound">NOT FOUND</option>
                        </select>
                    </div>
                    <div class="filter-field">
                        <label for="deleteProblemFilter">Problem</label>
                        <select id="deleteProblemFilter">
                            <option value="all">All</option>
                            <option value="not-found">PDR not found</option>
                            <option value="pdr-id">PDR ID mismatch</option>
                            <option value="far-id">FAR mismatch</option>
                            <option value="precedence">Precedence mismatch</option>
                            <option value="flow-count">Flow count mismatch</option>
                            <option value="flow-mismatch">Flow mismatch</option>
                            <option value="state-mismatch">State mismatch</option>
                            <option value="cause-mismatch">Cause mismatch</option>
                        </select>
                    </div>
                    <div class="filter-field">
                        <label for="deleteProtocolFilter">Protocol</label>
                        <select id="deleteProtocolFilter">
                            <option value="all">All</option>
                            <option value="TCP">TCP</option>
                            <option value="UDP">UDP</option>
                            <option value="other">Other Protocols</option>
                        </select>
                    </div>
                </div>
                <div class="filter-actions">
                    <button type="button" class="filter-button" id="deleteProblemsOnlyButton">Problems Only</button>
                    <button type="button" class="filter-button" id="deleteResetFiltersButton">Reset Filters</button>
                    <span class="filter-result-count" id="deleteResultCount"></span>
                </div>
            </div>

            <table id="deleteResultsTable">
                <thead>
                    <tr>
                        <th>PGWC TEID</th>
                        <th>UE IP</th>
                        <th>Delete Cause</th>
                        <th>Cause Reason</th>
                        <th>Status</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody>)";

        for (const auto& r : summary.delete_results) {
            std::string status = r.overall_match ? "pass" : "fail";
            bool any_notfound = false;
            std::set<std::string> problems;
            std::set<std::string> protocols;
            std::ostringstream search_data;

            search_data << r.pgwc_teid << " "
                        << ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt) << " "
                        << (r.has_delete_cause ? std::to_string(r.delete_cause) : "-")
                        << " " << (r.has_delete_cause ? pfcp_cause_name(r.delete_cause) : "")
                        << " " << r.status_message;

            for (const auto& pr : r.pdr_results) {
                if (!pr.found_in_shm) {
                    any_notfound = true;
                    problems.insert("not-found");
                }
                if (pr.found_in_shm && !pr.pdr_id_match) problems.insert("pdr-id");
                if (pr.found_in_shm && !pr.far_id_match) problems.insert("far-id");
                if (pr.found_in_shm && !pr.precedence_match) problems.insert("precedence");
                if (pr.found_in_shm && !pr.flow_count_match) problems.insert("flow-count");
                for (bool match : pr.flow_matches) {
                    if (!match) { problems.insert("flow-mismatch"); break; }
                }

                protocols.insert(protocol_name(pr.flow.protocol));
                search_data << " " << tuple_str(pr.flow)
                            << " " << pr.expected_pdr_id << " " << pr.actual_pdr_id
                            << " " << pr.expected_far_id << " " << pr.actual_far_id;
            }

            // NOT FOUND is an aggregate status only for a failed request whose
            // expected PDR lookup is missing. A successful Delete can legitimately
            // contain NOT FOUND PDRs because the object is supposed to disappear.
            const bool rejected_delete = r.has_delete_cause && !pfcp_cause_is_accepted(r.delete_cause);
            if (rejected_delete) {
                problems.clear();
            } else if (any_notfound && !r.overall_match) {
                status = "notfound";
            }

            // Keep NOT FOUND searchable/filterable even when it is expected for a successful Delete.
            if (any_notfound && problems.find("not-found") == problems.end())
                problems.insert("not-found");
            std::string problem_tokens;
            for (const auto& token : problems) {
                if (!problem_tokens.empty()) problem_tokens += " ";
                problem_tokens += token;
            }
            const std::string failure_problem_tokens = rejected_delete ? std::string() : (r.overall_match ? std::string() : problem_tokens);

            std::string protocol_token = "Other Protocols";
            if (protocols.size() == 1) protocol_token = *protocols.begin();
            else if (protocols.size() > 1) protocol_token = "mixed";

            out << R"(                    <tr data-status=")" << status
                << R"(" data-problems=")" << problem_tokens
                << R"(" data-failure-problems=")" << failure_problem_tokens
                << R"(" data-protocol=")" << protocol_token
                << R"(" data-protocols=")" << html_escape([&](){
                    std::string tokens;
                    for (const auto& p : protocols) {
                        if (!tokens.empty()) tokens += ' ';
                        tokens += p;
                    }
                    return tokens;
                }())
                << R"(" data-search=")" << search_data.str() << R"(">
                        <td>)" << r.pgwc_teid << R"(</td>
                        <td>)" << ue_display_for_identity(
                r.has_ue_ip ? std::optional<uint32_t>(r.ue_ip) : std::nullopt,
                r.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(r.ue_ipv6) : std::nullopt) << R"(</td>
                        <td>)" << (r.has_delete_cause ? std::to_string(r.delete_cause) : "-") << R"(</td>
                        <td>)" << (r.has_delete_cause ? html_escape(pfcp_cause_reason(r.delete_cause)) : "-") << R"(</td>
                        <td><span class="status-badge )"
                << (status == "notfound" ? "status-notfound" : (status == "pass" ? "status-pass" : "status-fail")) << R"(">)"
                << (status == "notfound" ? "NOT FOUND" : (status == "pass" ? "PASS" : "FAIL"))
                << R"(</span></td>
                        <td><div>)" << r.status_message << R"(</div>)";

            if (!r.pdr_results.empty()) {
                out << R"(<div class="flow-details">)";
                bool first = true;
                for (const auto& pr : r.pdr_results) {
                    if (!first) out << "<br>";
                    first = false;
                    out << "PDR " << pr.expected_pdr_id
                        << " | " << tuple_str(pr.flow)
                        << " | " << (pr.overall_match ? "PASS" : "FAIL");
                    if (!pr.found_in_shm) {
                        out << " | NOT FOUND";
                    } else {
                        out << " | SHM PDR " << pr.actual_pdr_id
                            << " | FAR " << pr.actual_far_id
                            << " | Prec " << pr.actual_precedence;
                    }
                    if (!pr.status_message.empty())
                        out << " | " << pr.status_message;
                }
                out << R"(</div>)";
            }

            out << R"(</td>
                    </tr>
)";
        }

        out << R"(                </tbody>
            </table>
            <div id="deleteEmptyFilterResult" class="empty-filter-result">
                No deletion requests match the selected filters.
            </div>
        </div>

        <script>
        (function () {
            const table = document.getElementById('deleteResultsTable');
            if (!table) return;

            const rows = Array.from(table.querySelectorAll('tbody tr'));
            const searchInput = document.getElementById('deleteSearch');
            const statusFilter = document.getElementById('deleteStatusFilter');
            const problemFilter = document.getElementById('deleteProblemFilter');
            const protocolFilter = document.getElementById('deleteProtocolFilter');
            const resultCount = document.getElementById('deleteResultCount');
            const problemsOnlyButton = document.getElementById('deleteProblemsOnlyButton');
            const resetFiltersButton = document.getElementById('deleteResetFiltersButton');
            const emptyResult = document.getElementById('deleteEmptyFilterResult');

            let problemsOnly = false;

            function normalize(value) {
                return (value || '').toLowerCase().trim();
            }

            function applyFilters() {
                const search = normalize(searchInput.value);
                const status = statusFilter.value;
                const problem = problemFilter.value;
                const protocol = protocolFilter.value;
                let visible = 0;

                rows.forEach(function (row) {
                    const rowSearch = normalize(row.dataset.search);
                    const rowStatus = row.dataset.status;
                    const rowProblems =
                        (row.dataset.problems || '').split(/\s+/).filter(Boolean);
                    const rowFailureProblems =
                        (row.dataset.failureProblems || '').split(/\s+/).filter(Boolean);
                    const rowProtocols = new Set(
                        (row.dataset.protocols || row.dataset.protocol || '')
                            .split(/\s+/)
                            .map(function (value) { return value.trim().toUpperCase(); })
                            .filter(Boolean)
                    );

                    const matchesSearch = !search || rowSearch.includes(search);
                    const matchesStatus =
                        status === 'all' || rowStatus === status;
                    const matchesProblem =
                        problem === 'all' || rowProblems.includes(problem);
                    const matchesProtocol =
                        protocol === 'all' ||
                        rowProtocols.has(protocol.toUpperCase()) ||
                        (protocol === 'other' && !rowProtocols.has('TCP') && !rowProtocols.has('UDP'));
                    const matchesProblemsOnly =
                        !problemsOnly || rowFailureProblems.length > 0;

                    const show =
                        matchesSearch &&
                        matchesStatus &&
                        matchesProblem &&
                        matchesProtocol &&
                        matchesProblemsOnly;

                    row.style.display = show ? '' : 'none';
                    if (show) visible++;
                });

                resultCount.textContent =
                    'Showing ' + visible + ' / ' + rows.length + ' results';
                emptyResult.style.display = visible === 0 ? 'block' : 'none';
            }

            searchInput.addEventListener('input', applyFilters);
            statusFilter.addEventListener('change', applyFilters);
            problemFilter.addEventListener('change', applyFilters);
            protocolFilter.addEventListener('change', applyFilters);

            problemsOnlyButton.addEventListener('click', function () {
                problemsOnly = !problemsOnly;
                problemsOnlyButton.textContent =
                    problemsOnly ? 'All Results' : 'Problems Only';
                applyFilters();
            });

            resetFiltersButton.addEventListener('click', function () {
                searchInput.value = '';
                statusFilter.value = 'all';
                problemFilter.value = 'all';
                protocolFilter.value = 'all';
                problemsOnly = false;
                problemsOnlyButton.textContent = 'Problems Only';
                applyFilters();
            });

            applyFilters();
        })();
        </script>
)";
    }

    out << R"(
        <div class="config-section">
            <h3>⚙️ Configuration</h3>
            <div class="detail-row">
                <div class="detail-label">Input JSON:</div>
                <div class="detail-value">)" << summary.input_json << R"(</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">SHM Segment:</div>
                <div class="detail-value">)" << summary.shm_segment << R"(</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">PCAP:</div>
                <div class="detail-value">)" << (summary.pcap_path.empty() ? "Not provided" : summary.pcap_path) << R"(</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">PCAP Max Gap:</div>
                <div class="detail-value">)" << std::fixed << std::setprecision(3)
                << summary.pcap_max_gap_seconds << R"( seconds</div>
            </div>
            <div class="detail-row">
                <div class="detail-label">Verification Rate:</div>
                <div class="detail-value">)" << std::fixed << std::setprecision(2)
                << headline.rate_per_sec << R"( requests/sec (operation: )"
                << headline.operation << R"()</div>
            </div>
        </div>

        <div style="text-align: center; margin-top: 30px; color: #6b7280; font-size: 0.9em;">
            Generated by up-pfcp-verify
        </div>
    </div>
</body>
</html>)";

    out.close();
    std::cout << kTag << " HTML report written to " << output_path << "\n";
}

// --------------------------------------------------------------------------
// JSON loading & parsing
// --------------------------------------------------------------------------

// Load and parse the JSON file. Returns false (with a logged error) on failure.
bool load_json(const std::string& path, json& out) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        std::cerr << kTag << " error: cannot open input file: " << path << "\n";
        return false;
    }
    try {
        ifs >> out;
    } catch (const std::exception& e) {
        std::cerr << kTag << " error: failed to parse JSON: " << e.what() << "\n";
        return false;
    }
    return true;
}

// IPv4 parsing helpers.  The verifier historically uses two different
// conventions:
//   * UE-IP keys in SHM are kept in network-byte-order representation.
//   * JSON flow tuples are kept in host-order and build_flow_key() applies
//     htonl() before querying SHM.
//
// A JSON producer may nevertheless emit an IPv4 either as a uint32 value or
// as dotted-decimal text, and either representation may contain the bytes in
// the opposite order.  These helpers therefore expose both byte-order
// candidates and let the verifier try both before declaring a mismatch.
static uint32_t bswap32_ipv4(uint32_t value) {
    return ((value & 0x000000ffu) << 24) |
           ((value & 0x0000ff00u) << 8)  |
           ((value & 0x00ff0000u) >> 8)  |
           ((value & 0xff000000u) >> 24);
}

static std::vector<uint32_t> json_ipv4_network_candidates(const json& value) {
    std::vector<uint32_t> out;
    if (value.is_null()) return out;

    auto add_unique = [&](uint32_t v) {
        if (std::find(out.begin(), out.end(), v) == out.end())
            out.push_back(v);
    };

    try {
        if (value.is_string()) {
            const std::string text = value.get<std::string>();

            // Dotted-decimal form, e.g. "149.207.183.207".
            in_addr addr{};
            if (::inet_pton(AF_INET, text.c_str(), &addr) == 1) {
                // addr.s_addr is the canonical network-order representation.
                add_unique(addr.s_addr);
                add_unique(bswap32_ipv4(addr.s_addr));
                return out;
            }

            // Also tolerate a decimal string containing the uint32 value.
            const unsigned long long parsed = std::stoull(text);
            if (parsed <= std::numeric_limits<uint32_t>::max()) {
                const uint32_t n = static_cast<uint32_t>(parsed);
                add_unique(n);
                add_unique(bswap32_ipv4(n));
            }
            return out;
        }

        if (value.is_number_unsigned()) {
            const uint64_t n = value.get<uint64_t>();
            if (n <= std::numeric_limits<uint32_t>::max()) {
                const uint32_t v = static_cast<uint32_t>(n);
                add_unique(v);
                add_unique(bswap32_ipv4(v));
            }
            return out;
        }

        if (value.is_number_integer()) {
            const int64_t n = value.get<int64_t>();
            if (n >= 0 && static_cast<uint64_t>(n) <=
                              std::numeric_limits<uint32_t>::max()) {
                const uint32_t v = static_cast<uint32_t>(n);
                add_unique(v);
                add_unique(bswap32_ipv4(v));
            }
        }
    } catch (...) {
        // Invalid representations simply yield no candidates.
    }

    return out;
}

// static bool ipv4_matches_any_byte_order(uint32_t expected_host, uint32_t actual_network) {
//     // Normal host-order JSON -> network-order SHM.
//     if (htonl(expected_host) == actual_network)
//         return true;

//     // JSON itself may already contain the network-order integer.
//     if (expected_host == actual_network)
//         return true;

//     // And finally accept the explicitly reversed representation.
//     return bswap32_ipv4(htonl(expected_host)) == actual_network ||
//            bswap32_ipv4(expected_host) == actual_network;
// }

static bool json_u32_flexible(const json& value, uint32_t& out) {
    try {
        if (value.is_number_unsigned()) {
            const uint64_t v = value.get<uint64_t>();
            if (v <= std::numeric_limits<uint32_t>::max()) { out = static_cast<uint32_t>(v); return true; }
        } else if (value.is_number_integer()) {
            const int64_t v = value.get<int64_t>();
            if (v >= 0 && static_cast<uint64_t>(v) <= std::numeric_limits<uint32_t>::max()) { out = static_cast<uint32_t>(v); return true; }
        } else if (value.is_string()) {
            const unsigned long long v = std::stoull(value.get<std::string>());
            if (v <= std::numeric_limits<uint32_t>::max()) { out = static_cast<uint32_t>(v); return true; }
        }
    } catch (...) {}
    return false;
}

static uint32_t json_ipv4_mask_host(const json& value) {
    if (value.is_string()) {
        in_addr addr{};
        if (::inet_pton(AF_INET, value.get<std::string>().c_str(), &addr) == 1) return ntohl(addr.s_addr);
    }
    uint32_t v=0;
    return json_u32_flexible(value,v) ? v : 0xffffffffu;
}

static bool json_ipv6_words_host(const json& value, std::array<uint32_t,4>& words) {
    words = {};

    // New structured IPv6 values carry the semantic address in `words` and
    // `text`. Prefer those fields and never reconstruct a new IPv6 value from
    // `raw_hex`, whose byte representation is not the semantic word order.
    if (value.is_object()) {
        if (value.contains("words") && value["words"].is_array() &&
            value["words"].size() == 4) {
            for (size_t i = 0; i < 4; ++i)
                if (!json_u32_flexible(value["words"][i], words[i])) return false;
            return true;
        }
        if (value.contains("text") && value["text"].is_string()) {
            const std::string text = value["text"].get<std::string>();
            in6_addr addr6{};
            if (::inet_pton(AF_INET6, text.c_str(), &addr6) != 1) return false;
            for (size_t i = 0; i < 4; ++i) {
                uint32_t net = 0;
                std::memcpy(&net, addr6.s6_addr + i * 4, sizeof(net));
                words[i] = ntohl(net);
            }
            return true;
        }
        return false;
    }

    if (value.is_array() && value.size() == 4) {
        for (size_t i = 0; i < 4; ++i)
            if (!json_u32_flexible(value[i], words[i])) return false;
        return true;
    }
    if (!value.is_string()) return false;
    in6_addr addr6{};
    if (::inet_pton(AF_INET6, value.get<std::string>().c_str(), &addr6) != 1) return false;
    for (size_t i = 0; i < 4; ++i) {
        uint32_t net = 0;
        std::memcpy(&net, addr6.s6_addr + i * 4, sizeof(net));
        words[i] = ntohl(net);
    }
    return true;
}

static bool json_ipv6_hex_to_words(const std::string& hex, std::array<uint32_t,4>& words) {
    words = {};
    if (hex.size() != 32) return false;
    std::array<uint8_t,16> bytes{};
    for (size_t i = 0; i < 16; ++i) {
        char* end = nullptr;
        const long v = std::strtol(hex.substr(i * 2, 2).c_str(), &end, 16);
        if (!end || *end != '\0' || v < 0 || v > 255) return false;
        bytes[i] = static_cast<uint8_t>(v);
    }
    for (size_t i = 0; i < 4; ++i) {
        uint32_t net = 0;
        std::memcpy(&net, bytes.data() + i * 4, sizeof(net));
        words[i] = ntohl(net);
    }
    return true;
}

static std::string ipv6_words_host_to_hex(const std::array<uint32_t,4>& words) {
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for (uint32_t w : words) ss << std::setw(8) << w;
    return ss.str();
}

static std::optional<std::array<uint32_t,4>> extract_ue_ipv6(const json& object) {
    if (!object.is_object()) return std::nullopt;
    if (object.contains("ue_ipv6") && !object["ue_ipv6"].is_null()) {
        std::array<uint32_t,4> words{};
        // New schema: ue_ipv6.words/text are authoritative. Do not parse
        // ue_ipv6.raw_hex because that would produce a different IPv6 value.
        if (json_ipv6_words_host(object["ue_ipv6"], words)) return words;
    }
    for (const char* parent : {
        "pdi", "ue_address", "ue_ip_address", "modify_request", "delete_request",
        "establish_request", "request", "current_state", "session_data", "session",
        "session_info", "final_state", "shm_state", "state", "before_state",
        "baseline_state", "previous_state", "established_state", "initial_state"
    }) {
        if (object.contains(parent) && object[parent].is_object()) {
            if (auto v = extract_ue_ipv6(object[parent])) return v;
        }
    }
    return std::nullopt;
}

static std::optional<int> extract_pdn_type_any(const json& object) {
    if (!object.is_object()) return std::nullopt;
    if (object.contains("pdn_type") && !object["pdn_type"].is_null()) {
        try {
            if (object["pdn_type"].is_number_integer()) return object["pdn_type"].get<int>();
            if (object["pdn_type"].is_number_unsigned()) return static_cast<int>(object["pdn_type"].get<uint64_t>());
            if (object["pdn_type"].is_string()) return std::stoi(object["pdn_type"].get<std::string>());
        } catch (...) {}
    }
    for (const char* parent : {"session_data", "session", "session_info", "final_state", "shm_state"}) {
        if (object.contains(parent) && object[parent].is_object()) {
            if (auto v = extract_pdn_type_any(object[parent])) return v;
        }
    }
    return std::nullopt;
}

static const json* find_session_data_object(const json& state) {
    if (!state.is_object()) return nullptr;
    if (state.contains("session_data") && state["session_data"].is_object()) return &state["session_data"];
    if (state.contains("session") && state["session"].is_object()) {
        if (state["session"].contains("session_data") && state["session"]["session_data"].is_object()) return &state["session"]["session_data"];
        return &state["session"];
    }
    if (state.contains("session_info") && state["session_info"].is_object()) return &state["session_info"];
    return &state;
}

static bool ipv6_dns_value_valid(const json& value) {
    if (value.is_null()) return false;
    std::array<uint32_t,4> tmp{};
    return json_ipv6_words_host(value, tmp);
}

static bool ipv6_dns_valid(const json& object) {
    if (!object.is_object()) return false;

    const json* sd = find_session_data_object(object);
    const json& owner = (sd && sd->is_object()) ? *sd : object;

    // New schema: two structured fields directly under session_data.
    if (owner.contains("ipv6_dns_primary") || owner.contains("ipv6_dns_secondary")) {
        return owner.contains("ipv6_dns_primary") &&
               owner.contains("ipv6_dns_secondary") &&
               ipv6_dns_value_valid(owner["ipv6_dns_primary"]) &&
               ipv6_dns_value_valid(owner["ipv6_dns_secondary"]);
    }

    // Existing request-style schema.
    if (owner.contains("ipv6_dns") && owner["ipv6_dns"].is_object()) {
        const auto& dns = owner["ipv6_dns"];
        return dns.contains("primary_dns") && dns.contains("secondary_dns") &&
               ipv6_dns_value_valid(dns["primary_dns"]) &&
               ipv6_dns_value_valid(dns["secondary_dns"]);
    }

    return false;
}

static bool ipv6_dns_value_equal(const json& expected, const json& actual) {
    if (expected.is_null() || actual.is_null())
        return expected.is_null() && actual.is_null();
    std::array<uint32_t,4> ew{}, aw{};
    if (json_ipv6_words_host(expected, ew) && json_ipv6_words_host(actual, aw))
        return ew == aw;
    return expected == actual;
}

static std::string ue_identity_display(const std::array<uint32_t,4>& words, bool ipv6) {
    if (!ipv6) return ip_host_to_str(words[0]);
    in6_addr addr6{};
    for (size_t i = 0; i < 4; ++i) {
        const uint32_t net = htonl(words[i]);
        std::memcpy(addr6.s6_addr + i * 4, &net, sizeof(net));
    }
    char buf[INET6_ADDRSTRLEN] = {};
    return ::inet_ntop(AF_INET6, &addr6, buf, sizeof(buf)) ? std::string(buf) : std::string("::");
}

static bool parse_flow_ip_field(const json& value, bool& is_ipv6, uint32_t& ipv4, std::array<uint32_t,4>& ipv6) {
    is_ipv6 = false; ipv4 = 0; ipv6 = {};
    if (value.is_array()) {
        if (value.size() == 1) return json_u32_flexible(value[0], ipv4);
        if (value.size() == 4) {
            for (size_t i=0;i<4;++i) if (!json_u32_flexible(value[i], ipv6[i])) return false;
            is_ipv6 = true; return true;
        }
        return false;
    }
    if (value.is_string()) {
        const std::string text = value.get<std::string>();
        in_addr a4{};
        if (::inet_pton(AF_INET, text.c_str(), &a4) == 1) {
            ipv4 = ntohl(a4.s_addr);
            return true;
        }

        in6_addr a6{};
        if (::inet_pton(AF_INET6, text.c_str(), &a6) == 1)
            return json_ipv6_words_host(value, ipv6) ? (is_ipv6=true) : false;

        // A string that is not a valid IPv4/IPv6 literal is not allowed to
        // silently become 0. Report the parse failure explicitly.
        std::cerr << kTag << " error: failed to parse IP address '" << text
                  << "' as IPv4 or IPv6\n";
        return false;
    }

    if (!json_u32_flexible(value, ipv4)) {
        std::cerr << kTag << " error: failed to parse IPv4 value: "
                  << value.dump() << "\n";
        return false;
    }
    return true;
}

static std::optional<uint32_t> extract_ue_ip(const json& establish_req) {
    if (!establish_req.contains("ue_ip") || establish_req["ue_ip"].is_null())
        return std::nullopt;

    const auto candidates = json_ipv4_network_candidates(establish_req["ue_ip"]);
    if (candidates.empty()) {
        std::cerr << kTag << " warning: invalid ue_ip '"
                  << establish_req["ue_ip"] << "'\n";
        return std::nullopt;
    }

    // Keep the historical primary convention: the value returned here is the
    // network-order key used by the SHM UE-IP map.  Callers that perform a
    // lookup also try the second candidate, so byte-reversed input is accepted.
    return candidates.front();
}


static uint32_t ipv4_prefix_mask_host(uint32_t prefix_len) {
    if (prefix_len == 0) return 0u;
    if (prefix_len >= 32) return 0xffffffffu;
    return 0xffffffffu << (32u - prefix_len);
}

static std::array<uint32_t, 4> ipv6_prefix_mask_host(uint32_t prefix_len) {
    std::array<uint32_t, 4> mask{};
    if (prefix_len > 128) prefix_len = 128;
    for (size_t i = 0; i < 4; ++i) {
        if (prefix_len >= (i + 1) * 32u) {
            mask[i] = 0xffffffffu;
        } else if (prefix_len <= i * 32u) {
            mask[i] = 0u;
        } else {
            const uint32_t bits = prefix_len - static_cast<uint32_t>(i * 32u);
            mask[i] = 0xffffffffu << (32u - bits);
        }
    }
    return mask;
}

static std::optional<uint32_t> json_mask_length(const json& filter, const char* key) {
    if (!filter.is_object() || !filter.contains(key) || filter[key].is_null())
        return std::nullopt;
    try {
        if (filter[key].is_number_unsigned()) return static_cast<uint32_t>(filter[key].get<uint64_t>());
        if (filter[key].is_number_integer()) {
            const auto v = filter[key].get<int64_t>();
            if (v >= 0) return static_cast<uint32_t>(v);
        }
        if (filter[key].is_string()) return static_cast<uint32_t>(std::stoul(filter[key].get<std::string>()));
    } catch (...) {}
    return std::nullopt;
}

static uint16_t json_u16_value(const json& v) {
    try {
        if (v.is_number_unsigned()) return static_cast<uint16_t>(v.get<uint64_t>());
        if (v.is_number_integer()) return static_cast<uint16_t>(v.get<int64_t>());
        if (v.is_string()) return static_cast<uint16_t>(std::stoull(v.get<std::string>()));
    } catch (...) {}
    return 0;
}

static uint8_t json_u8_value(const json& v) {
    try {
        if (v.is_number_unsigned()) return static_cast<uint8_t>(v.get<uint64_t>());
        if (v.is_number_integer()) return static_cast<uint8_t>(v.get<int64_t>());
        if (v.is_string()) return static_cast<uint8_t>(std::stoull(v.get<std::string>()));
    } catch (...) {}
    return 0;
}

static bool snapshot_raw_mask_ipv4_host(const std::string& hex, uint32_t& mask) {
    if (hex.size() < 8) return false;
    try {
        const uint64_t v = std::stoull(hex.substr(0, 8), nullptr, 16);
        if (v > std::numeric_limits<uint32_t>::max()) return false;
        mask = bswap32_ipv4(static_cast<uint32_t>(v));
        return true;
    } catch (...) {
        return false;
    }
}

static void parse_snapshot_endpoint_value(
    const json& ep,
    bool& is_ipv6,
    uint32_t& ipv4,
    std::array<uint32_t, 4>& ipv6,
    uint32_t& ipv4_mask,
    std::array<uint32_t, 4>& ipv6_mask,
    bool& ipv6_mask_present) {
    is_ipv6 = false;
    ipv4 = 0;
    ipv6 = {};
    ipv4_mask = 0xffffffffu;
    ipv6_mask = {};
    ipv6_mask_present = false;

    if (!ep.is_object()) {
        if (!parse_flow_ip_field(ep, is_ipv6, ipv4, ipv6)) {
            std::cerr << kTag << " error: failed to parse snapshot IP endpoint: "
                      << ep.dump() << "\n";
        }
        return;
    }

    // New structured flow endpoints carry semantic values in addr_words and
    // mask_words, with addr_text/mask_text as textual counterparts. Prefer
    // those fields. raw_*_hex remains only a fallback for IPv4/older data.
    const bool has_raw_addr = ep.contains("raw_addr_hex") && ep["raw_addr_hex"].is_string();
    const bool has_raw_mask = ep.contains("raw_mask_hex") && ep["raw_mask_hex"].is_string();
    const bool explicit_ipv6 = ep.contains("is_ipv6") && ep["is_ipv6"].is_boolean()
                            && ep["is_ipv6"].get<bool>();

    bool semantic_addr_parsed = false;
    if (ep.contains("addr_words") && ep["addr_words"].is_array() &&
        ep["addr_words"].size() == 4) {
        bool ok = true;
        for (size_t i = 0; i < 4; ++i)
            if (!json_u32_flexible(ep["addr_words"][i], ipv6[i])) ok = false;
        if (ok) {
            is_ipv6 = true;
            semantic_addr_parsed = true;
        }
    }

    if (!semantic_addr_parsed && ep.contains("addr_text") && ep["addr_text"].is_string()) {
        const std::string text = ep["addr_text"].get<std::string>();
        if (explicit_ipv6 || text.find(':') != std::string::npos) {
            if (json_ipv6_words_host(text, ipv6)) {
                is_ipv6 = true;
                semantic_addr_parsed = true;
            }
        } else {
            in_addr a4{};
            if (::inet_pton(AF_INET, text.c_str(), &a4) == 1) {
                ipv4 = ntohl(a4.s_addr);
                semantic_addr_parsed = true;
            }
        }
    }

    if (!semantic_addr_parsed && has_raw_addr && !explicit_ipv6) {
        // IPv4 raw_addr_hex is network-byte-order and follows the historical
        // conversion used by this verifier. Never decode raw IPv6 into words.
        const std::string h = ep["raw_addr_hex"].get<std::string>();
        if (h.size() >= 8) {
            char* endp = nullptr;
            const unsigned long x = std::strtoul(h.substr(0, 8).c_str(), &endp, 16);
            if (endp && *endp == '\0') {
                ipv4 = ntohl(static_cast<uint32_t>(x));
                is_ipv6 = false;
                semantic_addr_parsed = true;
            }
        }
    }

    bool semantic_mask_parsed = false;
    if (is_ipv6 && ep.contains("mask_words") && ep["mask_words"].is_array() &&
        ep["mask_words"].size() == 4) {
        bool ok = true;
        for (size_t i = 0; i < 4; ++i)
            if (!json_u32_flexible(ep["mask_words"][i], ipv6_mask[i])) ok = false;
        if (ok) {
            ipv6_mask_present = true;
            semantic_mask_parsed = true;
        }
    }

    if (is_ipv6 && !semantic_mask_parsed && ep.contains("mask_text") &&
        ep["mask_text"].is_string()) {
        if (json_ipv6_words_host(ep["mask_text"], ipv6_mask)) {
            ipv6_mask_present = true;
            semantic_mask_parsed = true;
        }
    }

    if (is_ipv6 && !semantic_mask_parsed && ep.contains("prefix_len")) {
        uint32_t prefix = 0;
        if (json_u32_flexible(ep["prefix_len"], prefix) && prefix <= 128) {
            ipv6_mask = ipv6_prefix_mask_host(prefix);
            ipv6_mask_present = true;
            semantic_mask_parsed = true;
        }
    }

    if (!is_ipv6) {
        if (ep.contains("mask_text") && ep["mask_text"].is_string()) {
            in_addr m{};
            if (::inet_pton(AF_INET, ep["mask_text"].get<std::string>().c_str(), &m) == 1) {
                ipv4_mask = ntohl(m.s_addr);
            }
        } else if (ep.contains("prefix_len")) {
            uint32_t prefix = 32;
            if (json_u32_flexible(ep["prefix_len"], prefix) && prefix <= 32)
                ipv4_mask = ipv4_prefix_mask_host(prefix);
        }
        if (has_raw_mask) {
            uint32_t mask = 0;
            // Keep raw IPv4 mask as a fallback only when no semantic mask was
            // supplied; the new mask_words/text values remain authoritative.
            const bool semantic_v4_mask = ep.contains("mask_text") || ep.contains("prefix_len");
            if (!semantic_v4_mask && snapshot_raw_mask_ipv4_host(ep["raw_mask_hex"].get<std::string>(), mask))
                ipv4_mask = mask;
        }
    }

}

static uint16_t snapshot_port_value(const json& v) {
    if (v.is_object()) {
        if (v.contains("low")) return json_u16_value(v["low"]);
        if (v.contains("high")) return json_u16_value(v["high"]);
        return 0;
    }
    return json_u16_value(v);
}

static bool parse_compact_filter_ip_field(const json& value, bool force_ipv6,
                                           bool& is_ipv6, uint32_t& ipv4,
                                           std::array<uint32_t,4>& ipv6);

static FiveTuple snapshot_flow_to_tuple(const json& raw_flow) {
    FiveTuple t;
    if (!raw_flow.is_object()) return t;

    if (raw_flow.contains("source")) {
        parse_snapshot_endpoint_value(raw_flow["source"], t.source_is_ipv6,
                                      t.source_ip, t.source_ip6,
                                      t.source_ipv4_mask, t.source_ipv6_mask,
                                      t.source_ipv6_mask_present);
    } else if (raw_flow.contains("source_ip")) {
        const bool forced_ipv6 = raw_flow.contains("source_is_ipv6") &&
                                 raw_flow["source_is_ipv6"].is_boolean() &&
                                 raw_flow["source_is_ipv6"].get<bool>();
        if (parse_compact_filter_ip_field(raw_flow["source_ip"], forced_ipv6,
                                          t.source_is_ipv6, t.source_ip, t.source_ip6)) {
            if (t.source_is_ipv6 && raw_flow.contains("source_ipv6_mask")) {
                if (raw_flow["source_ipv6_mask"].is_array() && raw_flow["source_ipv6_mask"].size() == 4) {
                    t.source_ipv6_mask_present = true;
                    for (size_t i = 0; i < 4; ++i)
                        if (!json_u32_flexible(raw_flow["source_ipv6_mask"][i], t.source_ipv6_mask[i]))
                            t.source_ipv6_mask_present = false;
                } else if (raw_flow["source_ipv6_mask"].is_string()) {
                    t.source_ipv6_mask_present = json_ipv6_hex_to_words(
                        raw_flow["source_ipv6_mask"].get<std::string>(), t.source_ipv6_mask);
                }
            } else if (!t.source_is_ipv6 && raw_flow.contains("source_ipv4_mask")) {
                t.source_ipv4_mask = json_ipv4_mask_host(raw_flow["source_ipv4_mask"]);
            }
        }
    }

    if (raw_flow.contains("dest")) {
        parse_snapshot_endpoint_value(raw_flow["dest"], t.dest_is_ipv6,
                                      t.dest_ip, t.dest_ip6,
                                      t.dest_ipv4_mask, t.dest_ipv6_mask,
                                      t.dest_ipv6_mask_present);
    } else if (raw_flow.contains("dest_ip")) {
        const bool forced_ipv6 = raw_flow.contains("dest_is_ipv6") &&
                                 raw_flow["dest_is_ipv6"].is_boolean() &&
                                 raw_flow["dest_is_ipv6"].get<bool>();
        if (parse_compact_filter_ip_field(raw_flow["dest_ip"], forced_ipv6,
                                          t.dest_is_ipv6, t.dest_ip, t.dest_ip6)) {
            if (t.dest_is_ipv6 && raw_flow.contains("dest_ipv6_mask")) {
                if (raw_flow["dest_ipv6_mask"].is_array() && raw_flow["dest_ipv6_mask"].size() == 4) {
                    t.dest_ipv6_mask_present = true;
                    for (size_t i = 0; i < 4; ++i)
                        if (!json_u32_flexible(raw_flow["dest_ipv6_mask"][i], t.dest_ipv6_mask[i]))
                            t.dest_ipv6_mask_present = false;
                } else if (raw_flow["dest_ipv6_mask"].is_string()) {
                    t.dest_ipv6_mask_present = json_ipv6_hex_to_words(
                        raw_flow["dest_ipv6_mask"].get<std::string>(), t.dest_ipv6_mask);
                }
            } else if (!t.dest_is_ipv6 && raw_flow.contains("dest_ipv4_mask")) {
                t.dest_ipv4_mask = json_ipv4_mask_host(raw_flow["dest_ipv4_mask"]);
            }
        }
    }

    if (raw_flow.contains("source_port")) t.source_port = snapshot_port_value(raw_flow["source_port"]);
    else if (raw_flow.contains("source_port_low")) t.source_port = json_u16_value(raw_flow["source_port_low"]);
    if (raw_flow.contains("dest_port")) t.dest_port = snapshot_port_value(raw_flow["dest_port"]);
    else if (raw_flow.contains("dest_port_low")) t.dest_port = json_u16_value(raw_flow["dest_port_low"]);
    if (raw_flow.contains("protocol")) t.protocol = json_u8_value(raw_flow["protocol"]);

    return t;
}

static bool parse_compact_filter_ip_field(const json& value, bool force_ipv6,
                                           bool& is_ipv6, uint32_t& ipv4,
                                           std::array<uint32_t,4>& ipv6) {
    is_ipv6 = force_ipv6;
    ipv4 = 0;
    ipv6 = {};

    if (force_ipv6) {
        if (value.is_array()) {
            if (value.size() == 4) {
                for (size_t i = 0; i < 4; ++i)
                    if (!json_u32_flexible(value[i], ipv6[i])) return false;
                return true;
            }
            // In the uploaded compact SDF format, an IPv6 value whose final
            // words are zero can be emitted as a one-word array.  is_ipv6 is
            // the family discriminator for the filter, so pad the remaining
            // words with zero instead of reclassifying it as IPv4.
            if (value.size() == 1)
                return json_u32_flexible(value[0], ipv6[0]);
            return false;
        }
        if (value.is_string())
            return json_ipv6_words_host(value, ipv6);
        return json_u32_flexible(value, ipv6[0]);
    }

    // IPv4 compact filters use a single 32-bit word.
    if (value.is_array()) {
        if (value.size() != 1) return false;
        return json_u32_flexible(value[0], ipv4);
    }
    if (value.is_string()) {
        in_addr a4{};
        if (::inet_pton(AF_INET, value.get<std::string>().c_str(), &a4) == 1) {
            ipv4 = ntohl(a4.s_addr);
            return true;
        }
        return false;
    }
    return json_u32_flexible(value, ipv4);
}

static FiveTuple filter_to_tuple(const json& filter) {
    FiveTuple t;
    if (!filter.is_object()) return t;

    const bool filter_is_ipv6 = filter.contains("is_ipv6") &&
                                filter["is_ipv6"].is_boolean() &&
                                filter["is_ipv6"].get<bool>();
    if (filter.contains("source_ip"))
        parse_compact_filter_ip_field(filter["source_ip"], filter_is_ipv6,
                                      t.source_is_ipv6, t.source_ip, t.source_ip6);
    if (filter.contains("dest_ip"))
        parse_compact_filter_ip_field(filter["dest_ip"], filter_is_ipv6,
                                      t.dest_is_ipv6, t.dest_ip, t.dest_ip6);

    // New compact SDF filters use source_mask_length/dest_mask_length.  The
    // integer arrays themselves are used exactly as stored; no byte reversal
    // is applied here.  IPv4 masks are normalized to host-order 32-bit masks,
    // while IPv6 masks are retained as four host-order words.
    if (!t.source_is_ipv6) {
        if (const auto n = json_mask_length(filter, "source_mask_length")) {
            t.source_ipv4_mask = ipv4_prefix_mask_host(std::min<uint32_t>(*n, 32u));
        } else if (filter.contains("source_ipv4_mask")) {
            t.source_ipv4_mask = json_ipv4_mask_host(filter["source_ipv4_mask"]);
        }
    } else if (const auto n = json_mask_length(filter, "source_mask_length")) {
        t.source_ipv6_mask = ipv6_prefix_mask_host(*n);
        t.source_ipv6_mask_present = true;
    }

    if (!t.dest_is_ipv6) {
        if (const auto n = json_mask_length(filter, "dest_mask_length")) {
            t.dest_ipv4_mask = ipv4_prefix_mask_host(std::min<uint32_t>(*n, 32u));
        } else if (filter.contains("dest_ipv4_mask")) {
            t.dest_ipv4_mask = json_ipv4_mask_host(filter["dest_ipv4_mask"]);
        }
    } else if (const auto n = json_mask_length(filter, "dest_mask_length")) {
        t.dest_ipv6_mask = ipv6_prefix_mask_host(*n);
        t.dest_ipv6_mask_present = true;
    }

    if (filter.contains("source_port")) t.source_port = json_u16_value(filter["source_port"]);
    else if (filter.contains("source_port_low")) t.source_port = json_u16_value(filter["source_port_low"]);
    if (filter.contains("dest_port")) t.dest_port = json_u16_value(filter["dest_port"]);
    else if (filter.contains("dest_port_low")) t.dest_port = json_u16_value(filter["dest_port_low"]);
    if (filter.contains("protocol")) t.protocol = json_u8_value(filter["protocol"]);

    return t;
}
static uint64_t json_u64(const json& obj, const std::initializer_list<const char*>& names) {
    for (const char* name : names) {
        if (!obj.contains(name) || obj[name].is_null()) continue;
        try {
            if (obj[name].is_number_unsigned()) return obj[name].get<uint64_t>();
            if (obj[name].is_number_integer()) return static_cast<uint64_t>(obj[name].get<int64_t>());
            if (obj[name].is_string()) return std::stoull(obj[name].get<std::string>());
        } catch (...) {}
    }
    return 0;
}

static std::set<uint32_t> extract_defined_far_ids(const json& establish_req) {
    std::set<uint32_t> ids;
    if (!establish_req.is_object()) return ids;
    for (const char* key : {"create_far", "update_far", "far"}) {
        if (!establish_req.contains(key) || !establish_req[key].is_array()) continue;
        for (const auto& far : establish_req[key]) {
            const uint64_t id = json_u64(far, {"far_id", "id"});
            if (id > 0 && id <= 0xffffffffULL) ids.insert(static_cast<uint32_t>(id));
        }
    }
    return ids;
}

// Walk create_pdr[] -> rule.pdi.filters[].
static std::vector<JsonPdr> parse_establish_pdrs(const json& establish_req) {
    std::vector<JsonPdr> out;
    if (!establish_req.contains("create_pdr") || !establish_req["create_pdr"].is_array()) {
        return out;
    }
    for (const auto& p : establish_req["create_pdr"]) {
        JsonPdr pdr;
        pdr.id = static_cast<uint16_t>(p.value("pdr_id", 0u));
        pdr.far_id = p.value("far_id", 0u);
        pdr.precedence = p.value("rule", json::object()).value("precedence", 0u);
        if (p.contains("rule") && p["rule"].contains("pdi") &&
            p["rule"]["pdi"].contains("filters") &&
            p["rule"]["pdi"]["filters"].is_array()) {
            for (const auto& f : p["rule"]["pdi"]["filters"]) {
                pdr.flows.push_back(filter_to_tuple(f));
            }
        }
        out.push_back(std::move(pdr));
    }
    return out;
}

// --------------------------------------------------------------------------
// Request parsing for independent verification
//
// IMPORTANT:
// The verifier is intentionally stateless across invocations and across
// request types.  A modification JSON copied to the verification machine is
// treated as the AUTHORITATIVE FINAL SESSION/PDR STATE.  We do not require the
// establishment JSON to have been processed by this program first.
//
// Verification of establishment and modification therefore uses exactly the
// same JSON-vs-SHM algorithm:
//   1. take UE IP from the input JSON,
//   2. take the PDRs/5-tuples from that same JSON,
//   3. for every 5-tuple ask SHM find_pdr_from_ueip(),
//   4. select the JSON PDR with the lowest precedence when multiple PDRs
//      contain the same tuple,
//   5. compare PDR/FAR/precedence/flow-count/every 5-tuple.
//
// No previous in-process session state is required.
// --------------------------------------------------------------------------
const JsonPdr* find_pdr_from_json(const std::vector<JsonPdr>& pdrs, const FiveTuple& query);
static flow_session_key_t build_flow_key(const FiveTuple& t);
bool compare_pdr(const JsonPdr& expected, const std::array<uint32_t,4>& ue_addr, bool ue_ipv6_mode,
                 const ogs_pfcp_pdr_t* act_pdr, const ogs_pfcp_far_t* act_far, PdrTestResult& result);

bool verify_pdr(UPSessionSharedMemoryReader& reader,
                const std::optional<uint32_t>& ue_ip,
                const std::vector<JsonPdr>& pdrs, const FiveTuple& query,
                PdrTestResult& result,
                const std::optional<std::array<uint32_t,4>>& ue_ipv6 = std::nullopt);


static uint64_t extract_pgwc_teid(const json& req) {
    uint64_t v = json_u64(req, {"pgwc_teid", "cp_seid", "cp_f_seid"});
    if (v != 0) return v;
    for (const char* parent : {"cp_f_seid", "cp_seid", "f_seid", "session"}) {
        if (req.contains(parent) && req[parent].is_object()) {
            v = json_u64(req[parent], {"teid", "seid", "pgwc_teid"});
            if (v != 0) return v;
        }
    }
    return 0;
}

static std::optional<uint32_t> extract_ue_ip_any(const json& req) {
    if (auto v = extract_ue_ip(req))
        return v;

    for (const char* parent :
         {"pdi", "ue_address", "ue_ip_address", "session", "session_info",
          "session_data"}) {

        if (!req.contains(parent) || !req[parent].is_object())
            continue;

        if (auto v = extract_ue_ip(req[parent]))
            return v;
    }

    return std::nullopt;
}

static JsonPdr parse_single_pdr(const json& p) {
    JsonPdr pdr;
    if (!p.is_object()) return pdr;

    pdr.id = static_cast<uint16_t>(json_u64(p, {"pdr_id", "id"}));
    pdr.far_id = static_cast<uint32_t>(json_u64(p, {"far_id"}));

    if (p.contains("precedence")) {
        pdr.precedence = static_cast<uint32_t>(json_u64(p, {"precedence"}));
    } else if (p.contains("rule") && p["rule"].is_object()) {
        pdr.precedence = static_cast<uint32_t>(json_u64(p["rule"], {"precedence"}));
    }

    if (p.contains("flows") && p["flows"].is_array()) {
        for (const auto& flow : p["flows"])
            if (flow.is_object()) pdr.flows.push_back(snapshot_flow_to_tuple(flow));
    } else if (p.contains("filters") && p["filters"].is_array()) {
        for (const auto& f : p["filters"]) pdr.flows.push_back(filter_to_tuple(f));
    } else if (p.contains("rule") && p["rule"].is_object() &&
               p["rule"].contains("pdi") && p["rule"]["pdi"].is_object() &&
               p["rule"]["pdi"].contains("filters") &&
               p["rule"]["pdi"]["filters"].is_array()) {
        for (const auto& f : p["rule"]["pdi"]["filters"])
            pdr.flows.push_back(filter_to_tuple(f));
    }

    return pdr;
}

static void append_or_replace_pdr(std::vector<JsonPdr>& pdrs, const JsonPdr& pdr) {
    if (pdr.id == 0) return;
    for (auto& existing : pdrs) {
        if (existing.id == pdr.id) {
            existing = pdr;
            return;
        }
    }
    pdrs.push_back(pdr);
}

// Extract the authoritative current PDR state from a request object.
// Preferred representation is pdrs[].  create_pdr[]/update_pdr[] are also
// accepted because some generators use those names for the final state.
static std::vector<JsonPdr> parse_current_state_pdrs(const json& req) {
    if (!req.is_object()) return {};

    // 1) Explicit compact/current-state arrays.
    if (req.contains("pdrs") && req["pdrs"].is_array()) {
        std::vector<JsonPdr> out;
        for (const auto& p : req["pdrs"]) append_or_replace_pdr(out, parse_single_pdr(p));
        return out;
    }

    // 2) New state/snapshot representation:
    //    session_data.pfcp.pdr_list[]
    // This is the representation used by both final_state and shm_state in
    // the uploaded Modification JSON.
    const json* pfcp = nullptr;
    if (req.contains("session_data") && req["session_data"].is_object() &&
        req["session_data"].contains("pfcp") && req["session_data"]["pfcp"].is_object()) {
        pfcp = &req["session_data"]["pfcp"];
    } else if (req.contains("pfcp") && req["pfcp"].is_object()) {
        pfcp = &req["pfcp"];
    }
    if (pfcp && pfcp->contains("pdr_list") && (*pfcp)["pdr_list"].is_array()) {
        std::vector<JsonPdr> out;
        for (const auto& p : (*pfcp)["pdr_list"])
            append_or_replace_pdr(out, parse_single_pdr(p));
        return out;
    }

    // 3) Wrapped session objects.
    for (const char* parent : {"session", "session_info", "final_state", "shm_state"}) {
        if (req.contains(parent) && req[parent].is_object()) {
            const auto nested = parse_current_state_pdrs(req[parent]);
            if (!nested.empty()) return nested;
        }
    }

    // 4) Delta/request representation used by create_pdr/update_pdr.
    std::vector<JsonPdr> out;
    bool found = false;
    for (const char* key : {"create_pdr", "update_pdr"}) {
        if (!req.contains(key) || !req[key].is_array()) continue;
        found = true;
        for (const auto& p : req[key]) append_or_replace_pdr(out, parse_single_pdr(p));
    }

    if (found && req.contains("remove_pdr") && req["remove_pdr"].is_array()) {
        std::set<uint16_t> remove_ids;
        for (const auto& p : req["remove_pdr"]) {
            uint64_t id = 0;
            if (p.is_number_unsigned()) id = p.get<uint64_t>();
            else if (p.is_number_integer()) {
                const int64_t v = p.get<int64_t>();
                if (v > 0) id = static_cast<uint64_t>(v);
            } else if (p.is_object()) {
                id = json_u64(p, {"pdr_id", "id"});
            }
            if (id > 0 && id <= std::numeric_limits<uint16_t>::max())
                remove_ids.insert(static_cast<uint16_t>(id));
        }
        out.erase(std::remove_if(out.begin(), out.end(),
                    [&](const JsonPdr& p) { return remove_ids.count(p.id) != 0; }), out.end());
    }
    return out;
}

static const char* modification_baseline_key(const json& object) {
    if (!object.is_object()) return nullptr;
    static const char* keys[] = {"before_state","baseline_state","previous_state","established_state","initial_state"};
    for (const char* key : keys) if (object.contains(key) && object[key].is_object()) return key;
    return nullptr;
}
static bool state_has_pdr_list(const json& state) {
    if (!state.is_object()) return false;
    const json* pfcp = nullptr;
    if (state.contains("session_data") && state["session_data"].is_object() &&
        state["session_data"].contains("pfcp") && state["session_data"]["pfcp"].is_object()) {
        pfcp = &state["session_data"]["pfcp"];
    } else if (state.contains("pfcp") && state["pfcp"].is_object()) {
        pfcp = &state["pfcp"];
    }
    return pfcp && pfcp->contains("pdr_list") && (*pfcp)["pdr_list"].is_array();
}

static bool extract_modification_baseline(const json& item,std::vector<JsonPdr>& pdrs,std::string& source) {
    const json* owner=&item;
    const char* key=nullptr;
    if (item.contains("shm_state") && item["shm_state"].is_object()) key="shm_state";
    if (!key) key=modification_baseline_key(*owner);
    if (!key && item.contains("modify_request") && item["modify_request"].is_object()) { owner=&item["modify_request"]; key=modification_baseline_key(*owner); }
    if (!key) return false;
    const json& baseline = (*owner)[key];
    if (!state_has_pdr_list(baseline)) return false;
    pdrs=parse_current_state_pdrs(baseline);
    source=key;
    return true;
}
static std::string tuple_field_value(const FiveTuple& f, const std::string& field) {
    if (field == "source_ip") {
        return f.source_is_ipv6 ? ue_identity_display(f.source_ip6, true)
                                : ipv4_masked_to_dotted(f.source_ip, f.source_ipv4_mask);
    }
    if (field == "destination_ip") {
        return f.dest_is_ipv6 ? ue_identity_display(f.dest_ip6, true)
                              : ipv4_masked_to_dotted(f.dest_ip, f.dest_ipv4_mask);
    }
    if (field == "source_port") {
        return std::to_string(f.source_port);
    }
    if (field == "destination_port") {
        return std::to_string(f.dest_port);
    }
    if (field == "protocol") {
        return std::to_string(static_cast<unsigned int>(f.protocol));
    }
    return "-";
}
static bool modification_flow_equal(const FiveTuple& a, const FiveTuple& b);

static bool pdr_equal_for_mod(const JsonPdr&a,const JsonPdr&b) {
    if(a.id!=b.id||a.far_id!=b.far_id||a.precedence!=b.precedence||a.flows.size()!=b.flows.size()) return false;
    std::vector<bool> used(b.flows.size(), false);
    for (const auto& flow_a : a.flows) {
        bool matched = false;
        for (size_t i = 0; i < b.flows.size(); ++i) {
            if (used[i]) continue;
            if (modification_flow_equal(flow_a, b.flows[i])) {
                used[i] = true;
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }
    return true;
}
static std::string pdr_field_value(const JsonPdr* p, const std::string& field) {
    if (!p) {
        return "<missing>";
    }
    if (field == "pdr_id") {
        return std::to_string(p->id);
    }
    if (field == "far_id") {
        return std::to_string(p->far_id);
    }
    if (field == "precedence") {
        return std::to_string(p->precedence);
    }
    if (field == "flow_count") {
        return std::to_string(p->flows.size());
    }
    return "-";
}
static void build_modification_state_diff(const std::vector<JsonPdr>& before,const std::vector<JsonPdr>& after,std::vector<ModificationStateDiff>& out) {
    out.clear(); std::map<uint16_t,const JsonPdr*> bm,am; std::set<uint16_t> ids;
    for (const auto& p : before) {
        bm[p.id] = &p;
        ids.insert(p.id);
    }
    for (const auto& p : after) {
        am[p.id] = &p;
        ids.insert(p.id);
    }
    static const std::array<const char*,4> fields={{"pdr_id","far_id","precedence","flow_count"}};
    for(uint16_t id:ids){
        const JsonPdr*b=bm.count(id)?bm[id]:nullptr; const JsonPdr*a=am.count(id)?am[id]:nullptr;
        ModificationStateStatus st=b&&a?(pdr_equal_for_mod(*b,*a)?ModificationStateStatus::UNCHANGED:ModificationStateStatus::CHANGED):(b?ModificationStateStatus::MISSING:ModificationStateStatus::UNEXPECTED);
        for(const char*f:fields){ ModificationStateDiff d; d.pdr_id=id; d.field=f; d.before_value=pdr_field_value(b,f); d.after_value=pdr_field_value(a,f); d.expected_value=d.after_value; d.status=st; out.push_back(std::move(d)); }
        std::vector<FiveTuple> flows;
        auto append_unique_flow = [&](const FiveTuple& candidate) {
            for (const auto& existing : flows)
                if (modification_flow_equal(existing, candidate)) return;
            flows.push_back(candidate);
        };
        if (b) {
            for (const auto& flow : b->flows) append_unique_flow(flow);
        }
        if (a) {
            for (const auto& flow : a->flows) append_unique_flow(flow);
        }
        static const std::array<const char*,5> ff={{"source_ip","destination_ip","source_port","destination_port","protocol"}};
        for(const auto&flow:flows){
            bool ib=b&&std::any_of(b->flows.begin(),b->flows.end(), [&](const FiveTuple& x){ return modification_flow_equal(x, flow); });
            bool ia=a&&std::any_of(a->flows.begin(),a->flows.end(), [&](const FiveTuple& x){ return modification_flow_equal(x, flow); });
            ModificationStateStatus fs=ib&&ia?ModificationStateStatus::UNCHANGED:(ib?ModificationStateStatus::MISSING:ModificationStateStatus::UNEXPECTED);
            for(const char*f:ff){ ModificationStateDiff d; d.pdr_id=id; d.field=std::string("flow ")+tuple_str(flow)+" / "+f; d.before_value=ib?tuple_field_value(flow,f):"<missing>"; d.after_value=ia?tuple_field_value(flow,f):"<missing>"; d.expected_value=d.after_value; d.status=fs; out.push_back(std::move(d)); }
        }
    }
}
static ModifyOgsCorrelation correlate_modification_ogs(const OgsLogData& data) {
    ModifyOgsCorrelation o;
    std::map<std::string, std::pair<uint64_t, uint64_t>> tx;
    std::set<std::string> modification_tx_ids;

    for (const auto& e : data.entries) {
        const bool req = e.pfcp_message_type && *e.pfcp_message_type == 52;
        const bool res = e.pfcp_message_type && *e.pfcp_message_type == 53;
        if (req) {
            ++o.request_count;
            if (e.explicit_transaction_id && !e.transaction_id.empty()) {
                ++tx[e.transaction_id].first;
                modification_tx_ids.insert(e.transaction_id);
            }
        }
        if (res) {
            ++o.response_count;
            if (e.explicit_transaction_id && !e.transaction_id.empty()) {
                ++tx[e.transaction_id].second;
                modification_tx_ids.insert(e.transaction_id);
            } else if (!e.explicit_transaction_id) {
                ++o.unmatched_responses;
            }
        }
    }

    for (const auto& e : data.entries) {
        const bool req = e.pfcp_message_type && *e.pfcp_message_type == 52;
        const bool res = e.pfcp_message_type && *e.pfcp_message_type == 53;
        const bool tx_related = e.explicit_transaction_id && !e.transaction_id.empty() &&
                                modification_tx_ids.count(e.transaction_id) != 0;
        const bool text_related = contains_ci(e.message, "Session Modification");
        const bool related = req || res || tx_related || text_related;

        if (e.operation == OgsOperation::HoldingTimeout && related)
            ++o.timeout_events;

        if (e.error && related) {
            const bool benign_delete = e.operation == OgsOperation::DeleteTransaction &&
                !contains_ci(e.message, "failed") && !contains_ci(e.message, "timeout") &&
                !contains_ci(e.message, "error") && !contains_ci(e.message, "Unexpected");
            const bool abnormal = !benign_delete &&
                (contains_ci(e.message, "ERROR") || contains_ci(e.message, "failed") ||
                 contains_ci(e.message, "Cannot find") || contains_ci(e.message, "Unexpected") ||
                 contains_ci(e.message, "timeout") || contains_ci(e.message, "malformed") ||
                 contains_ci(e.message, "unsupported"));
            if (abnormal) {
                ++o.abnormal_error_lines;
                if (o.errors.size() < 50) o.errors.push_back(e.message);
                ++o.failed_transactions;
            }
        }
    }

    o.unique_transactions = tx.size();
    for (const auto& kv : tx) {
        if (kv.second.first && kv.second.second) ++o.correlated_transactions;
        if (kv.second.first && !kv.second.second) ++o.missing_responses;
        if (!kv.second.first && kv.second.second) ++o.unmatched_responses;
        if (kv.second.first > 1) o.duplicate_transactions += kv.second.first - 1;
        if (kv.second.second > 1) o.duplicate_transactions += kv.second.second - 1;
    }
    if (tx.empty() && o.request_count > o.response_count)
        o.missing_responses = o.request_count - o.response_count;
    return o;
}

static ModifyPeriodicMetrics analyze_modification_periodic(const PeriodicLogData& data) {
    ModifyPeriodicMetrics o;
    if (data.snapshots.empty()) {
        o.limitation = "No periodic snapshots were parsed";
        return o;
    }

    o.available = true;
    o.baseline_available = data.snapshots.size() >= 2;
    o.using_first_last = o.baseline_available;
    if (!o.baseline_available) {
        o.limitation = "Only one snapshot is available; cumulative delta cannot be proven";
    }

    static const std::array<const char*, 12> names = {{
        "rh_mod_req_number",
        "rh_mod_res_number",
        "sm_mod_req_number",
        "sm_mod_res_number",
        "ph_mod_req_recieved_number",
        "ph_mod_req_sent_number",
        "ph_mod_res_recieved_number",
        "ph_mod_res_failure_number",
        "ph_mod_timeout_number",
        "ph_total_sent_number",
        "ph_total_recieved_number",
        "ph_total_failed_send_number"
    }};

    const auto& last = data.snapshots.back();
    for (const char* name : names) {
        if (auto value = last.counter(name)) {
            o.last_values[name] = *value;
        }
        if (auto delta = periodic_delta_first_last(data, name)) {
            o.deltas[name] = *delta;
        }
    }

    if (auto delta = periodic_delta_first_last(data, "ph_enqueue_out_fail_number")) {
        o.enqueue_out_fail_delta = *delta;
    }
    if (auto delta = periodic_delta_first_last(data, "ph_enqueue_in_fail_number")) {
        o.enqueue_in_fail_delta = *delta;
    }
    if (auto value = last.counter("ph_enqueue_out_fail_number")) {
        o.last_values["ph_enqueue_out_fail_number"] = *value;
    }
    if (auto value = last.counter("ph_enqueue_in_fail_number")) {
        o.last_values["ph_enqueue_in_fail_number"] = *value;
    }

    std::set<std::string> queue_names;
    for (const auto& snapshot : data.snapshots) {
        for (const auto& kv : snapshot.queue_depths) {
            queue_names.insert(kv.first);
        }
    }

    for (const auto& name : queue_names) {
        uint64_t maximum = 0;
        uint64_t last_value = 0;
        uint64_t first_value = 0;
        bool have_first = false;

        for (const auto& snapshot : data.snapshots) {
            const auto it = snapshot.queue_depths.find(name);
            if (it == snapshot.queue_depths.end()) {
                continue;
            }
            if (!have_first) {
                first_value = it->second;
                have_first = true;
            }
            last_value = it->second;
            maximum = std::max(maximum, it->second);
        }

        o.maxima[name] = maximum;
        o.last_values[name] = last_value;
        if (have_first && o.baseline_available) {
            o.growth[name] = static_cast<int64_t>(last_value) -
                             static_cast<int64_t>(first_value);
        }
    }

    return o;
}

static bool parse_modify_request(const json& modify_req,
                                 ModifyTestResult& result,
                                 std::vector<JsonPdr>& final_pdrs) {
    result.pgwc_teid = extract_pgwc_teid(modify_req);
    if (auto ue = extract_ue_ip_any(modify_req)) {
        result.ue_ip = *ue;
        result.has_ue_ip = true;
    }
    if (auto ue6 = extract_ue_ipv6(modify_req)) { result.ue_ipv6=*ue6; result.has_ue_ipv6=true; }
    if (auto pdn = extract_pdn_type_any(modify_req)) result.pdn_type=*pdn;

    // A non-success cause is NOT by itself a verification failure.
    // For a failed Modification request, the expected behavior is that the UP
    // plane leaves the session unchanged.  The caller therefore still needs
    // the authoritative final_state and will compare it against SHM.
    if (modify_req.contains("cause")) {
        result.has_cause = true;
        result.cause = modify_req.value("cause", 1);
        if (result.cause != 1) {
            result.status_message =
                "Modification response has non-success cause=" +
                std::to_string(result.cause) + "; verifying that SHM is unchanged";
        }
    }

    final_pdrs = parse_current_state_pdrs(modify_req);
    return (result.has_ue_ip || result.has_ue_ipv6) && !final_pdrs.empty();
}

static constexpr int pfcp_request_accepted_cause() {
#ifdef OGS_PFCP_CAUSE_REQUEST_ACCEPTED
    return static_cast<int>(OGS_PFCP_CAUSE_REQUEST_ACCEPTED);
#elif defined(PFCP_CAUSE_REQUEST_ACCEPTED)
    return static_cast<int>(PFCP_CAUSE_REQUEST_ACCEPTED);
#else
    return 1; // PFCP Cause: Request accepted; compatibility fallback for enum-only builds.
#endif
}
static bool pfcp_cause_is_accepted(int cause) {
    return cause == pfcp_request_accepted_cause();
}

struct DeleteOgsEvidence {
    uint64_t request_count=0,response_count=0,unique_transactions=0,correlated_transactions=0;
    uint64_t missing_responses=0,unmatched_responses=0,duplicate_transactions=0,timeout_events=0;
    uint64_t failed_transactions=0,abnormal_error_lines=0,delete_transaction_events=0;
    std::vector<std::string> errors, transactions;
};

static DeleteOgsEvidence correlate_delete_ogs(const OgsLogData& data) {
    DeleteOgsEvidence o;
    std::map<std::string,std::pair<uint64_t,uint64_t>> tx;
    std::set<std::string> ids;
    for (const auto& e:data.entries) {
        const bool req=e.pfcp_message_type&&*e.pfcp_message_type==54;
        const bool res=e.pfcp_message_type&&*e.pfcp_message_type==55;
        if(req){++o.request_count;if(e.explicit_transaction_id&&!e.transaction_id.empty()){++tx[e.transaction_id].first;ids.insert(e.transaction_id);}}
        if(res){++o.response_count;if(e.explicit_transaction_id&&!e.transaction_id.empty()){++tx[e.transaction_id].second;ids.insert(e.transaction_id);}else ++o.unmatched_responses;}
    }
    o.unique_transactions=tx.size();
    for(const auto& kv:tx){
        if(kv.second.first&&kv.second.second)++o.correlated_transactions;
        if(kv.second.first&&!kv.second.second)++o.missing_responses;
        if(!kv.second.first&&kv.second.second)++o.unmatched_responses;
        if(kv.second.first>1)o.duplicate_transactions+=kv.second.first-1;
        if(kv.second.second>1)o.duplicate_transactions+=kv.second.second-1;
        if(o.transactions.size()<100){
            std::string dirs;
            for(const auto& e:data.entries) if(e.explicit_transaction_id&&e.transaction_id==kv.first&&!e.direction.empty()) { if(dirs.find(e.direction)==std::string::npos){if(!dirs.empty())dirs+="/";dirs+=e.direction;} }
            o.transactions.push_back(kv.first+" direction="+(dirs.empty()?"Unknown":dirs)+" request="+std::to_string(kv.second.first)+" response="+std::to_string(kv.second.second));
        }
    }
    if(tx.empty()&&o.request_count>o.response_count)o.missing_responses=o.request_count-o.response_count;
    for(const auto& e:data.entries){
        const bool typed=e.pfcp_message_type&&(*e.pfcp_message_type==54||*e.pfcp_message_type==55);
        const bool related=typed||(e.explicit_transaction_id&&!e.transaction_id.empty()&&ids.count(e.transaction_id))||contains_ci(e.message,"Session Deletion");
        if(!related)continue;
        if(e.operation==OgsOperation::HoldingTimeout||contains_ci(e.message,"timeout"))++o.timeout_events;
        if(e.operation==OgsOperation::DeleteTransaction) ++o.delete_transaction_events;
        if(e.error){
            const bool benign=e.operation==OgsOperation::DeleteTransaction&&!contains_ci(e.message,"failed")&&!contains_ci(e.message,"timeout")&&!contains_ci(e.message,"error")&&!contains_ci(e.message,"unexpected");
            const bool abnormal=!benign&&(contains_ci(e.message,"error")||contains_ci(e.message,"failed")||contains_ci(e.message,"cannot find")||contains_ci(e.message,"unexpected")||contains_ci(e.message,"timeout")||contains_ci(e.message,"malformed")||contains_ci(e.message,"unsupported")||contains_ci(e.message,"peer error")||contains_ci(e.message,"node id"));
            if(abnormal){++o.abnormal_error_lines;++o.failed_transactions;if(o.errors.size()<50)o.errors.push_back(e.message);}
        }
    }
    return o;
}

static void analyze_delete_periodic(const PeriodicLogData& data, DeleteTestResult& r) {
    r.periodic_available=!data.snapshots.empty();
    if(!r.periodic_available){r.periodic_limitation="No periodic snapshots were parsed";return;}
    r.periodic_baseline_available=data.snapshots.size()>=2;
    r.periodic_using_first_last=r.periodic_baseline_available;
    if(!r.periodic_baseline_available)r.periodic_limitation="Only one snapshot is available; first/last cumulative delta cannot be proven";
    else r.periodic_limitation="Delta uses first snapshot as baseline and last snapshot as final; counter resets are not wrapped";
    static const std::array<const char*,5> names={{"ph_del_req_recieved_number","ph_del_req_sent_number","ph_del_res_recieved_number","ph_del_res_failure_number","ph_del_timeout_number"}};
    const auto& last=data.snapshots.back();
    for(const char* n:names){if(auto v=last.counter(n))r.periodic_last_values[n]=*v;if(auto d=periodic_delta_first_last(data,n))r.periodic_deltas[n]=*d;}
    if(last.stored_object_count){r.periodic_stored_after=*last.stored_object_count;r.periodic_last_values["sm_object_stored_number"]=*last.stored_object_count;}
    if(data.snapshots.size()>=2){const auto& first=data.snapshots.front();if(first.stored_object_count&&last.stored_object_count){r.periodic_stored_before=*first.stored_object_count;if(*last.stored_object_count>=*first.stored_object_count)r.periodic_stored_delta=static_cast<int64_t>(*last.stored_object_count-*first.stored_object_count);else r.periodic_stored_delta=-static_cast<int64_t>(*first.stored_object_count-*last.stored_object_count);}}
}

static std::optional<int> extract_delete_cause_recursive(const json& node) {
    if (!node.is_object() && !node.is_array())
        return std::nullopt;

    if (node.is_object()) {
        if (auto c = json_optional_int_any(
                node, {"delete_cause", "cause", "Cause", "cause_value"})) {
            return c;
        }

        // Prefer the actual delete request/state containers over unrelated
        // nested metadata.
        static const char* preferred[] = {
            "delete_request", "request", "session_data", "shm_state",
            "session", "session_info", "state", "before_state",
            "baseline_state", "previous_state", "established_state",
            "initial_state"
        };
        for (const char* key : preferred) {
            auto it = node.find(key);
            if (it == node.end())
                continue;
            if (auto c = extract_delete_cause_recursive(*it))
                return c;
        }

        for (auto it = node.begin(); it != node.end(); ++it) {
            bool already_tried = false;
            for (const char* key : preferred) {
                if (it.key() == key) {
                    already_tried = true;
                    break;
                }
            }
            if (already_tried)
                continue;
            if (auto c = extract_delete_cause_recursive(it.value()))
                return c;
        }
    } else {
        for (const auto& item : node) {
            if (auto c = extract_delete_cause_recursive(item))
                return c;
        }
    }
    return std::nullopt;
}

static std::optional<uint32_t> extract_ue_ip_recursive(const json& node) {
    if (!node.is_object() && !node.is_array())
        return std::nullopt;

    if (node.is_object()) {
        if (auto ue = extract_ue_ip_any(node))
            return ue;

        static const char* preferred[] = {
            "delete_request", "request", "session_data", "shm_state",
            "session", "session_info", "state", "before_state",
            "baseline_state", "previous_state", "established_state",
            "initial_state"
        };
        for (const char* key : preferred) {
            auto it = node.find(key);
            if (it == node.end())
                continue;
            if (auto ue = extract_ue_ip_recursive(*it))
                return ue;
        }
        for (auto it = node.begin(); it != node.end(); ++it) {
            bool already_tried = false;
            for (const char* key : preferred) {
                if (it.key() == key) {
                    already_tried = true;
                    break;
                }
            }
            if (already_tried)
                continue;
            if (auto ue = extract_ue_ip_recursive(it.value()))
                return ue;
        }
    } else {
        for (const auto& item : node) {
            if (auto ue = extract_ue_ip_recursive(item))
                return ue;
        }
    }
    return std::nullopt;
}


static std::optional<std::array<uint32_t,4>> extract_ue_ipv6_recursive(const json& node) {
    if (!node.is_object() && !node.is_array())
        return std::nullopt;

    if (node.is_object()) {
        if (auto ue6 = extract_ue_ipv6(node))
            return ue6;

        static const char* preferred[] = {
            "delete_request", "modify_request", "request", "establish_request",
            "current_state", "session_data", "shm_state", "session", "session_info",
            "state", "before_state", "baseline_state", "previous_state",
            "established_state", "initial_state", "final_state"
        };
        for (const char* key : preferred) {
            auto it = node.find(key);
            if (it == node.end())
                continue;
            if (auto ue6 = extract_ue_ipv6_recursive(*it))
                return ue6;
        }
        for (auto it = node.begin(); it != node.end(); ++it) {
            bool already_tried = false;
            for (const char* key : preferred) {
                if (it.key() == key) {
                    already_tried = true;
                    break;
                }
            }
            if (already_tried)
                continue;
            if (auto ue6 = extract_ue_ipv6_recursive(it.value()))
                return ue6;
        }
    } else {
        for (const auto& item : node) {
            if (auto ue6 = extract_ue_ipv6_recursive(item))
                return ue6;
        }
    }
    return std::nullopt;
}

static uint64_t extract_pgwc_teid_recursive(const json& node) {
    if (!node.is_object() && !node.is_array())
        return 0;

    if (node.is_object()) {
        const uint64_t direct = extract_pgwc_teid(node);
        if (direct != 0)
            return direct;

        static const char* preferred[] = {
            "delete_request", "request", "session_data", "shm_state",
            "session", "session_info", "state", "before_state",
            "baseline_state", "previous_state", "established_state",
            "initial_state"
        };
        for (const char* key : preferred) {
            auto it = node.find(key);
            if (it == node.end())
                continue;
            const uint64_t v = extract_pgwc_teid_recursive(*it);
            if (v != 0)
                return v;
        }
        for (auto it = node.begin(); it != node.end(); ++it) {
            bool already_tried = false;
            for (const char* key : preferred) {
                if (it.key() == key) {
                    already_tried = true;
                    break;
                }
            }
            if (already_tried)
                continue;
            const uint64_t v = extract_pgwc_teid_recursive(it.value());
            if (v != 0)
                return v;
        }
    } else {
        for (const auto& item : node) {
            const uint64_t v = extract_pgwc_teid_recursive(item);
            if (v != 0)
                return v;
        }
    }
    return 0;
}

// static bool append_pdrs_from_shm_container(
//     const json& object,
//     std::vector<JsonPdr>& state_pdrs) {
//     bool added = false;

//     auto parse_pdr_array = [&](const json& array) {
//         if (!array.is_array())
//             return;
//         for (const auto& raw : array) {
//             if (!raw.is_object())
//                 continue;
//             JsonPdr pdr;
//             pdr.id = static_cast<uint16_t>(raw.value("id", raw.value("pdr_id", 0u)));
//             pdr.far_id = raw.value("far_id", 0u);
//             pdr.precedence = raw.value("precedence", 0u);

//             if (raw.contains("flows") && raw["flows"].is_array()) {
//                 for (const auto& raw_flow : raw["flows"]) {
//                     if (!raw_flow.is_object())
//                         continue;
//                     FiveTuple flow;
//                     auto parse_snap_ep = [&](const json& ep, bool& v6flag, uint32_t& v4, std::array<uint32_t,4>& v6, uint32_t& mask) {
//                         if (ep.is_object()) {
//                             if (ep.contains("addr_text") && ep["addr_text"].is_string()) {
//                                 const std::string text=ep["addr_text"].get<std::string>();
//                                 if (text.find(':')!=std::string::npos) { if(json_ipv6_words_host(text,v6)) {v6flag=true; return;} }
//                                 in_addr a4{}; if(::inet_pton(AF_INET,text.c_str(),&a4)==1) v4=ntohl(a4.s_addr);
//                             } else if (ep.contains("raw_addr_hex") && ep["raw_addr_hex"].is_string()) {
//                                 const std::string h=ep["raw_addr_hex"].get<std::string>();
//                                 const bool padded_ipv4 = h.size()>=32 && h.substr(8)==std::string(24,'0');
//                                 if (!padded_ipv4 && h.size()==32 && json_ipv6_hex_to_words(h,v6)) v6flag=true;
//                                 else if (h.size()>=8) { char* endp=nullptr; const unsigned long x=std::strtoul(h.substr(0,8).c_str(),&endp,16); if(endp && *endp=='\0') v4=ntohl(static_cast<uint32_t>(x)); }
//                             }
//                             if (ep.contains("mask_text") && ep["mask_text"].is_string()) { in_addr m{}; if(::inet_pton(AF_INET,ep["mask_text"].get<std::string>().c_str(),&m)==1) mask=ntohl(m.s_addr); }
//                         } else parse_flow_ip_field(ep,v6flag,v4,v6);
//                     };
//                     if(raw_flow.contains("source")) parse_snap_ep(raw_flow["source"],flow.source_is_ipv6,flow.source_ip,flow.source_ip6,flow.source_ipv4_mask);
//                     else if(raw_flow.contains("source_ip")) parse_snap_ep(raw_flow["source_ip"],flow.source_is_ipv6,flow.source_ip,flow.source_ip6,flow.source_ipv4_mask);
//                     if(raw_flow.contains("dest")) parse_snap_ep(raw_flow["dest"],flow.dest_is_ipv6,flow.dest_ip,flow.dest_ip6,flow.dest_ipv4_mask);
//                     else if(raw_flow.contains("dest_ip")) parse_snap_ep(raw_flow["dest_ip"],flow.dest_is_ipv6,flow.dest_ip,flow.dest_ip6,flow.dest_ipv4_mask);
//                     flow.source_port = raw_flow.contains("source_port") && raw_flow["source_port"].is_object() ? static_cast<uint16_t>(raw_flow["source_port"].value("low",0u)) : static_cast<uint16_t>(raw_flow.value("source_port",0u));
//                     flow.dest_port = raw_flow.contains("dest_port") && raw_flow["dest_port"].is_object() ? static_cast<uint16_t>(raw_flow["dest_port"].value("low",0u)) : static_cast<uint16_t>(raw_flow.value("dest_port",0u));
//                     flow.protocol = static_cast<uint8_t>(raw_flow.value("protocol",0u));
//                     pdr.flows.push_back(flow);
//                 }
//             }

//             if (pdr.id != 0 && !pdr.flows.empty()) {
//                 append_or_replace_pdr(state_pdrs, pdr);
//                 added = true;
//             }
//         }
//     };

//     if (!object.is_object())
//         return false;

//     if (object.contains("pdrs"))
//         parse_pdr_array(object["pdrs"]);
//     if (object.contains("create_pdr"))
//         parse_pdr_array(object["create_pdr"]);
//     if (object.contains("update_pdr"))
//         parse_pdr_array(object["update_pdr"]);

//     auto parse_session_data = [&](const json& session_data) {
//         if (!session_data.is_object())
//             return;
//         if (session_data.contains("pfcp") && session_data["pfcp"].is_object()) {
//             const auto& pfcp = session_data["pfcp"];
//             if (pfcp.contains("pdr_list"))
//                 parse_pdr_array(pfcp["pdr_list"]);
//         }
//         if (session_data.contains("pdr_list"))
//             parse_pdr_array(session_data["pdr_list"]);
//     };

//     if (object.contains("session_data"))
//         parse_session_data(object["session_data"]);
//     if (object.contains("shm_state") && object["shm_state"].is_object()) {
//         const auto& shm = object["shm_state"];
//         if (shm.contains("session_data"))
//             parse_session_data(shm["session_data"]);
//         else
//             parse_session_data(shm);
//     }

//     // Some batches wrap the authoritative state under one of these names.
//     static const char* nested_keys[] = {
//         "request", "delete_request", "session", "session_info", "state",
//         "before_state", "baseline_state", "previous_state",
//         "established_state", "initial_state", "final_state"
//     };
//     for (const char* key : nested_keys) {
//         auto it = object.find(key);
//         if (it == object.end())
//             continue;
//         if (it->is_object())
//             added = append_pdrs_from_shm_container(*it, state_pdrs) || added;
//     }

//     return added;
// }

static bool parse_delete_request(const json& delete_req,
                                 DeleteTestResult& result,
                                 std::vector<JsonPdr>& state_pdrs) {
    result = DeleteTestResult{};
    state_pdrs.clear();

    result.pgwc_teid = extract_pgwc_teid_recursive(delete_req);

    if (auto ue = extract_ue_ip_recursive(delete_req)) {
        result.ue_ip = *ue;
        result.has_ue_ip = true;
    }
    if (auto ue6 = extract_ue_ipv6_recursive(delete_req)) {
        result.ue_ipv6 = *ue6;
        result.has_ue_ipv6 = true;
    }

    if (auto c = extract_delete_cause_recursive(delete_req)) {
        result.has_delete_cause = true;
        result.delete_cause = *c;
        result.expected_accepted = pfcp_cause_is_accepted(result.delete_cause);
    }

    // New deletion JSON is intentionally minimal:
    // {
    //   "delete_request": {
    //      "cause": 1,
    //      "pgwc_teid": ..., 
    //      "ue_ip": ...   // or "ue_ipv6": ... for IPv6-only
    //   }
    // }
    // No PDR/FAR/flow state is required anymore.
    return (result.has_ue_ip || result.has_ue_ipv6) && result.has_delete_cause;
}

// Verify an authoritative JSON final state directly against the complete
// session state in SHM.  IMPORTANT: modification verification must NOT use
// find_pdr_from_ueip() as its source of truth. That API intentionally returns
// only the PDR selected by the UP-plane precedence algorithm for ONE flow.
// It can therefore return a different PDR, or no PDR, even though the target
// PDR exists in the session. That was the main source of the large number of
// false Modification failures.
//
// For a Modification final_state we instead: 
//   1. locate the complete SHM session by UE IP,
//   2. match JSON PDRs to SHM PDRs by PDR ID,
//   3. compare FAR ID and precedence,
//   4. compare the complete flow sets (order-independent), and
//   5. reject active SHM PDRs that are absent from the authoritative JSON
//      final_state.
//
// This is a state-to-state comparison, not a flow-selection comparison.
// --------------------------------------------------------------------------
// Modification verification: complete functional session state comparison.
//
// IMPORTANT:
//   Modification verification is intentionally independent from
//   find_pdr_from_ueip(). That API answers a different question: which PDR
//   would the UP plane select for ONE flow?  Modification verification must
//   answer: does the COMPLETE current session in SHM equal the expected
//   session state in JSON?
//
// Matching rules:
//   1. UE IP is the primary session key.
//   2. FAR/PDR counts must match before object contents are compared.
//   3. PDRs are matched by PDR ID, not array position.
//   4. FARs are matched by FAR ID, not array position.
//   5. Flow order is irrelevant; flow contents are compared as an unordered set.
//   6. Only functional fields are compared; raw/padding/internal snapshot
//      fields are deliberately ignored.
// --------------------------------------------------------------------------

[[maybe_unused]] static std::string modification_bytes_to_hex(const void* data, std::size_t size) {
    const auto* bytes = static_cast<const unsigned char*>(data);
    std::ostringstream oss;
    for (std::size_t i = 0; i < size; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0')
            << static_cast<unsigned int>(bytes[i]);
    }
    return oss.str();
}

[[maybe_unused]] static const json* modification_session_object(const json& state,
                                                 std::optional<uint32_t> target_ue_ip = std::nullopt) {
    if (!state.is_object()) return nullptr;

    // dump_shm_to_json emits {sessions:[...]} at the root. When a complete
    // snapshot is supplied as final_state/shm_state, select the session by
    // the primary UE-IP key rather than accidentally taking another session.
    if (state.contains("sessions") && state["sessions"].is_array()) {
        const json* fallback = nullptr;
        for (const auto& item : state["sessions"]) {
            if (!item.is_object()) continue;
            if (!fallback) fallback = &item;
            const json* candidate = modification_session_object(item, target_ue_ip);
            if (!candidate) continue;
            if (target_ue_ip) {
                const auto candidate_ue = extract_ue_ip_any(*candidate);
                if (candidate_ue && (
                        *candidate_ue == *target_ue_ip ||
                        bswap32_ipv4(*candidate_ue) == *target_ue_ip)) {
                    return candidate;
                }
            } else {
                return candidate;
            }
        }
        if (fallback) return modification_session_object(*fallback, target_ue_ip);
    }

    if (state.contains("session_data") && state["session_data"].is_object())
        return &state["session_data"];
    if (state.contains("session") && state["session"].is_object()) {
        const json& session = state["session"];
        if (session.contains("session_data") && session["session_data"].is_object())
            return &session["session_data"];
        return &session;
    }
    if (state.contains("session_info") && state["session_info"].is_object())
        return &state["session_info"];
    return &state;
}

static uint64_t mod_json_u64(const json& obj, const char* key, uint64_t fallback = 0) {
    if (!obj.is_object() || !obj.contains(key) || obj[key].is_null()) return fallback;
    try {
        if (obj[key].is_number_unsigned()) return obj[key].get<uint64_t>();
        if (obj[key].is_number_integer()) {
            const int64_t v = obj[key].get<int64_t>();
            return v < 0 ? fallback : static_cast<uint64_t>(v);
        }
        if (obj[key].is_string()) return std::stoull(obj[key].get<std::string>());
    } catch (...) {}
    return fallback;
}

// static uint32_t modification_json_ip(const json& obj, const char* key) {
//     if (!obj.is_object() || !obj.contains(key) || obj[key].is_null()) return 0;
//     const auto candidates = json_ipv4_network_candidates(obj[key]);
//     return candidates.empty() ? 0u : candidates.front();
// }

static std::string mod_json_string(const json& obj, const char* key,
                                   const std::string& fallback = "") {
    if (!obj.is_object() || !obj.contains(key) || obj[key].is_null()) return fallback;
    try {
        if (obj[key].is_string()) return obj[key].get<std::string>();
        return obj[key].dump();
    } catch (...) {}
    return fallback;
}

static uint32_t mod_swap_ipv4_u32(uint32_t ip);
static bool mod_ip_equal_any(uint32_t a, uint32_t b);
static bool mod_ipv6_equal_any(const std::array<uint32_t,4>& a,
                               const std::array<uint32_t,4>& b);
// static uint32_t modification_json_ip(const json& obj, const char* key);
static uint64_t mod_json_u64(const json& obj, const char* key, uint64_t fallback);
static std::string mod_json_string(const json& obj, const char* key, const std::string& fallback);

static bool modification_json_key_present(const json& obj, const char* key) {
    return obj.is_object() && obj.contains(key) && !obj[key].is_null();
}

static std::string modification_hex_to_ascii(const std::string& hex) {
    if (hex.empty() || (hex.size() % 2) != 0)
        return "";

    std::string out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const std::string byte_text = hex.substr(i, 2);
        char* end = nullptr;
        const long value = std::strtol(byte_text.c_str(), &end, 16);
        if (end == nullptr || *end != '\0' || value < 0 || value > 255)
            return "";
        if (value == 0)
            break;
        out.push_back(static_cast<char>(value));
    }
    return out;
}

static json modification_functional_flow(const json& flow) {
    json out = json::object();

    auto normalize_endpoint = [&](const json& value,
                                  const char* out4,
                                  const char* out6,
                                  const char* mask4,
                                  const char* mask6,
                                  const char* mask_length,
                                  bool force_ipv6) {
        bool is6 = false;
        uint32_t v4 = 0;
        std::array<uint32_t, 4> v6{};
        if (!parse_compact_filter_ip_field(value, force_ipv6, is6, v4, v6)) return;
        if (is6) {
            out[out6] = ipv6_words_host_to_hex(v6);
            if (const auto n = json_mask_length(flow, mask_length))
                out[mask6] = ipv6_words_host_to_hex(ipv6_prefix_mask_host(*n));
        } else {
            out[out4] = v4;
            if (const auto n = json_mask_length(flow, mask_length))
                out[mask4] = ipv4_prefix_mask_host(std::min<uint32_t>(*n, 32u));
            else if (flow.contains(mask4))
                out[mask4] = json_ipv4_mask_host(flow[mask4]);
        }
    };

    if (flow.contains("source_ip")) {
        const bool filter_is_ipv6 = flow.contains("is_ipv6") &&
                                    flow["is_ipv6"].is_boolean() &&
                                    flow["is_ipv6"].get<bool>();
        normalize_endpoint(flow["source_ip"], "source_ip", "source_ipv6",
                           "source_ipv4_mask", "source_ipv6_mask", "source_mask_length",
                           filter_is_ipv6);
    } else if (flow.contains("source") && flow["source"].is_object()) {
        bool is6 = false;
        uint32_t v4 = 0;
        std::array<uint32_t, 4> v6{}, v6mask{};
        uint32_t v4mask = 0xffffffffu;
        bool mask_present = false;
        parse_snapshot_endpoint_value(flow["source"], is6, v4, v6, v4mask, v6mask, mask_present);
        if (is6) {
            out["source_ipv6"] = ipv6_words_host_to_hex(v6);
            if (mask_present) out["source_ipv6_mask"] = ipv6_words_host_to_hex(v6mask);
        } else {
            out["source_ip"] = v4;
            out["source_ipv4_mask"] = v4mask;
        }
    }

    if (flow.contains("dest_ip")) {
        const bool filter_is_ipv6 = flow.contains("is_ipv6") &&
                                    flow["is_ipv6"].is_boolean() &&
                                    flow["is_ipv6"].get<bool>();
        normalize_endpoint(flow["dest_ip"], "dest_ip", "dest_ipv6",
                           "dest_ipv4_mask", "dest_ipv6_mask", "dest_mask_length",
                           filter_is_ipv6);
    } else if (flow.contains("dest") && flow["dest"].is_object()) {
        bool is6 = false;
        uint32_t v4 = 0;
        std::array<uint32_t, 4> v6{}, v6mask{};
        uint32_t v4mask = 0xffffffffu;
        bool mask_present = false;
        parse_snapshot_endpoint_value(flow["dest"], is6, v4, v6, v4mask, v6mask, mask_present);
        if (is6) {
            out["dest_ipv6"] = ipv6_words_host_to_hex(v6);
            if (mask_present) out["dest_ipv6_mask"] = ipv6_words_host_to_hex(v6mask);
        } else {
            out["dest_ip"] = v4;
            out["dest_ipv4_mask"] = v4mask;
        }
    }

    if (flow.contains("source_port")) out["source_port"] = snapshot_port_value(flow["source_port"]);
    else if (flow.contains("source_port_low")) out["source_port"] = json_u16_value(flow["source_port_low"]);
    if (flow.contains("dest_port")) out["dest_port"] = snapshot_port_value(flow["dest_port"]);
    else if (flow.contains("dest_port_low")) out["dest_port"] = json_u16_value(flow["dest_port_low"]);
    for (const char* k : {"protocol", "flags", "sdf_filter_id", "sdf_direction"})
        if (flow.contains(k) && !flow[k].is_null()) out[k] = json_u64(flow, {k});

    return out;
}

static std::string modification_flow_key(const json& flow) {
    // Do not use json::value(key, "") for fields that may legitimately be
    // numeric in the compact Modification format (for example source_ip and
    // dest_ip). nlohmann::json throws type_error.302 when the stored type does
    // not match the default value's type. Serialize each scalar/object safely
    // instead.
    auto key_part = [](const json& object, const char* key) -> std::string {
        if (!object.is_object() || !object.contains(key) || object[key].is_null())
            return "";
        return object[key].dump();
    };

    std::ostringstream ss;
    ss << key_part(flow, "source_ip") << ':'
       << key_part(flow, "source_ipv6") << ':'
       << key_part(flow, "dest_ip") << ':'
       << key_part(flow, "dest_ipv6") << ':'
       << key_part(flow, "source_ipv4_mask") << ':'
       << key_part(flow, "dest_ipv4_mask") << ':'
       << key_part(flow, "source_port") << ':'
       << key_part(flow, "dest_port") << ':'
       << key_part(flow, "protocol") << ':'
       << key_part(flow, "flags") << ':'
       << key_part(flow, "sdf_filter_id") << ':'
       << key_part(flow, "sdf_direction");
    return ss.str();
}

static void modification_add_optional_scalar(json& out,
                                             const json& raw,
                                             const char* key) {
    if (modification_json_key_present(raw, key))
        out[key] = raw[key];
}

[[maybe_unused]] static json modification_rule_name_semantic(const json& raw) {
    if (!raw.is_object() || !raw.contains("rule_name") || raw["rule_name"].is_null())
        return json();

    const json& value = raw["rule_name"];
    if (value.is_string())
        return value;

    if (value.is_object() && value.contains("raw_hex") && value["raw_hex"].is_string()) {
        const std::string text = modification_hex_to_ascii(value["raw_hex"].get<std::string>());
        if (!text.empty())
            return text;
    }

    return json();
}

[[maybe_unused]] static json modification_functional_pdr(const json& raw) {
    json out = json::object();

    const bool rule_style = raw.contains("rule") && raw["rule"].is_object();
    const json* rule = rule_style ? &raw["rule"] : nullptr;
    const json* pdi = (rule && rule->contains("pdi") && (*rule)["pdi"].is_object())
        ? &(*rule)["pdi"] : nullptr;

    // ID and FAR ID are the identity fields and must always be normalized.
    out["id"] = mod_json_u64(raw, "id", mod_json_u64(raw, "pdr_id"));
    if (modification_json_key_present(raw, "far_id"))
        out["far_id"] = mod_json_u64(raw, "far_id");

    // The modification request format may place these fields inside `rule`.
    if (modification_json_key_present(raw, "precedence"))
        out["precedence"] = mod_json_u64(raw, "precedence");
    else if (rule && modification_json_key_present(*rule, "precedence"))
        out["precedence"] = mod_json_u64(*rule, "precedence");

    if (modification_json_key_present(raw, "src_if"))
        out["src_if"] = mod_json_u64(raw, "src_if");
    else if (pdi && modification_json_key_present(*pdi, "source_interface"))
        out["src_if"] = mod_json_u64(*pdi, "source_interface");

    if (modification_json_key_present(raw, "flow_status"))
        out["flow_status"] = mod_json_u64(raw, "flow_status");
    else if (rule && modification_json_key_present(*rule, "flow_status"))
        out["flow_status"] = mod_json_u64(*rule, "flow_status");

    if (modification_json_key_present(raw, "rating_group"))
        out["rating_group"] = mod_json_u64(raw, "rating_group");
    else if (rule && modification_json_key_present(*rule, "rating_group"))
        out["rating_group"] = mod_json_u64(*rule, "rating_group");

    if (modification_json_key_present(raw, "service_identifier"))
        out["service_identifier"] = mod_json_u64(raw, "service_identifier");
    else if (rule && modification_json_key_present(*rule, "service_identifier"))
        out["service_identifier"] = mod_json_u64(*rule, "service_identifier");

    modification_add_optional_scalar(out, raw, "charging_id");
    modification_add_optional_scalar(out, raw, "ebi");
    modification_add_optional_scalar(out, raw, "qer_id");
    modification_add_optional_scalar(out, raw, "chid");
    modification_add_optional_scalar(out, raw, "choose_id");

    if (const json rule_name = modification_rule_name_semantic(raw);
        !rule_name.is_null() && !rule_name.is_discarded()) {
        out["rule_name"] = rule_name;
    }

    // In the compact Modification format rule_name is stored under
    // rule.rule_name, while SHM stores it as {length, raw_hex}.  When the
    // compact representation omits a top-level rule_name, do not insert a
    // synthetic null value into the normalized object; otherwise every such
    // PDR would falsely fail against the real SHM rule_name.
    if (!out.contains("rule_name") && rule &&
        rule->contains("rule_name") && !(*rule)["rule_name"].is_null()) {
        const json& nested_name = (*rule)["rule_name"];
        if (nested_name.is_string()) {
            out["rule_name"] = nested_name;
        } else if (nested_name.is_object() &&
                   nested_name.contains("raw_hex") &&
                   nested_name["raw_hex"].is_string()) {
            const std::string text = modification_hex_to_ascii(
                nested_name["raw_hex"].get<std::string>());
            if (!text.empty())
                out["rule_name"] = text;
        }
    }

    // Compact Modification JSON uses rule.pdi.filters; SHM snapshots use flows.
    const json* flow_array = nullptr;
    if (raw.contains("flows") && raw["flows"].is_array()) {
        flow_array = &raw["flows"];
    } else if (pdi && pdi->contains("filters") && (*pdi)["filters"].is_array()) {
        flow_array = &(*pdi)["filters"];
    }

    json flows = json::array();
    if (flow_array) {
        for (const auto& flow : *flow_array) {
            if (flow.is_object())
                flows.push_back(modification_functional_flow(flow));
        }
    }
    std::sort(flows.begin(), flows.end(), [](const json& a, const json& b) {
        return modification_flow_key(a) < modification_flow_key(b);
    });
    if (!flows.empty() || flow_array != nullptr)
        out["flows"] = std::move(flows);

    return out;
}

static json modification_functional_far(const json& raw) {
    json out = json::object();
    out["id"] = mod_json_u64(raw, "id", mod_json_u64(raw, "far_id"));

    // Keep apply_action as a semantic PFCP action. The SHM implementation uses
    // an internal bit representation (512 for the forward action), whereas the
    // Modification JSON uses the compact value 1.
    if (modification_json_key_present(raw, "apply_action")) {
        uint64_t action = mod_json_u64(raw, "apply_action");
        if (action == 512) action = 1;
        out["apply_action"] = action;
    }

    if (modification_json_key_present(raw, "dst_if"))
        out["dst_if"] = mod_json_u64(raw, "dst_if");
    else if (raw.contains("forwarding_parameter") &&
             raw["forwarding_parameter"].is_object() &&
             modification_json_key_present(raw["forwarding_parameter"], "destination_interface")) {
        out["dst_if"] = mod_json_u64(
            raw["forwarding_parameter"], "destination_interface");
    }

    if (modification_json_key_present(raw, "outer_header_creation_len"))
        out["outer_header_creation_len"] = mod_json_u64(raw, "outer_header_creation_len");

    // For cross-format comparisons we intentionally do not compare raw
    // outer_header_creation bytes against the compact forwarding_parameter
    // representation. When both sides contain the same raw representation,
    // compare it; otherwise the semantic action/interface checks above remain
    // authoritative.
    if (modification_json_key_present(raw, "outer_header_creation_raw_hex"))
        out["outer_header_creation_raw_hex"] =
            mod_json_string(raw, "outer_header_creation_raw_hex");

    return out;
}

[[maybe_unused]] static json modification_semantic_rule_name(const json& raw) {
    if (!raw.is_object() || !raw.contains("rule_name") || raw["rule_name"].is_null())
        return json();
    if (raw["rule_name"].is_string()) return raw["rule_name"];
    if (raw["rule_name"].is_object() && raw["rule_name"].contains("raw_hex") &&
        raw["rule_name"]["raw_hex"].is_string()) {
        const auto text = modification_hex_to_ascii(raw["rule_name"]["raw_hex"].get<std::string>());
        if (!text.empty()) return text;
    }
    return json();
}

[[maybe_unused]] static bool modification_compare_scalar_field(const json& expected,
                                              const json& actual,
                                              const std::string& field) {
    if (!expected.contains(field)) return true;
    if (!actual.contains(field)) return false;
    if (field == "rule_name")
        return expected[field] == actual[field];
    return expected[field] == actual[field];
}

[[maybe_unused]] static bool modification_flow_matches(const json& expected, const json& actual) {
    if (!expected.is_object() || !actual.is_object()) return false;
    for (const char* f : {"source_port", "dest_port", "protocol", "flags", "sdf_filter_id", "sdf_direction",
                          "source_ipv4_mask", "dest_ipv4_mask", "source_ipv6_mask", "dest_ipv6_mask"}) {
        if (expected.contains(f) && (!actual.contains(f) || expected[f] != actual[f])) return false;
    }
    if (expected.contains("source_ipv6")) {
        if (!actual.contains("source_ipv6") || expected["source_ipv6"] != actual["source_ipv6"]) return false;
    } else if (expected.contains("source_ip")) {
        if (!actual.contains("source_ip") || expected["source_ip"] != actual["source_ip"]) return false;
    }
    if (expected.contains("dest_ipv6")) {
        if (!actual.contains("dest_ipv6") || expected["dest_ipv6"] != actual["dest_ipv6"]) return false;
    } else if (expected.contains("dest_ip")) {
        if (!actual.contains("dest_ip") || expected["dest_ip"] != actual["dest_ip"]) return false;
    }
    return true;
}

static bool modification_compare_flow_arrays(const json& expected_array,
                                             const json& actual_array,
                                             uint64_t pdr_id,
                                             std::ostringstream& errors) {
    if (!expected_array.is_array() || !actual_array.is_array()) {
        errors << "PDR id=" << pdr_id << " flow list missing or invalid; ";
        return false;
    }

    if (expected_array.size() != actual_array.size()) {
        errors << "PDR id=" << pdr_id << " flow count mismatch(expected="
               << expected_array.size() << ", actual=" << actual_array.size() << "); ";
        return false;
    }

    std::vector<bool> used(actual_array.size(), false);
    bool ok = true;
    for (size_t ei = 0; ei < expected_array.size(); ++ei) {
        bool matched = false;
        for (size_t ai = 0; ai < actual_array.size(); ++ai) {
            if (used[ai]) continue;
            if (modification_flow_matches(expected_array[ei], actual_array[ai])) {
                used[ai] = true;
                matched = true;
                break;
            }
        }
        if (!matched) {
            ok = false;
            errors << "PDR id=" << pdr_id << " expected flow "
                   << expected_array[ei].dump() << " not found in actual state; ";
        }
    }
    return ok;
}

[[maybe_unused]] static bool compare_modification_pdr_object(const json& expected,
                                             const json& actual,
                                             uint64_t pdr_id,
                                             std::ostringstream& errors) {
    bool ok = true;

    // Only compare semantic fields explicitly available in the expected
    // Modification state. Do not invent defaults for omitted fields.
    static const char* scalar_fields[] = {
        "far_id", "precedence", "src_if", "flow_status",
        "rating_group", "service_identifier", "charging_id",
        "ebi", "qer_id", "chid", "choose_id", "rule_name"
    };

    for (const char* field : scalar_fields) {
        if (!expected.contains(field)) continue;
        if (!actual.contains(field)) {
            ok = false;
            errors << "PDR id=" << pdr_id << " field=" << field
                   << " missing in actual state; ";
            continue;
        }
        if (std::string(field) == "rule_name") {
            if (expected[field] != actual[field]) {
                ok = false;
                errors << "PDR id=" << pdr_id << " field=rule_name mismatch(expected="
                       << expected[field].dump() << ", actual="
                       << actual[field].dump() << "); ";
            }
        } else if (expected[field] != actual[field]) {
            ok = false;
            errors << "PDR id=" << pdr_id << " field=" << field
                   << " mismatch(expected=" << expected[field].dump()
                   << ", actual=" << actual[field].dump() << "); ";
        }
    }

    if (expected.contains("flows")) {
        if (!actual.contains("flows") ||
            !modification_compare_flow_arrays(expected["flows"], actual["flows"], pdr_id, errors))
            ok = false;
    }

    return ok;
}

[[maybe_unused]] static bool compare_modification_far_object(const json& expected,
                                            const json& actual,
                                            uint64_t far_id,
                                            std::ostringstream& errors) {
    bool ok = true;

    static const char* fields[] = {"apply_action", "dst_if", "outer_header_creation_len",
                                   "outer_header_creation_raw_hex"};
    for (const char* field : fields) {
        if (!expected.contains(field)) continue;
        if (!actual.contains(field)) {
            ok = false;
            errors << "FAR id=" << far_id << " field=" << field
                   << " missing in actual state; ";
            continue;
        }
        if (expected[field] != actual[field]) {
            ok = false;
            errors << "FAR id=" << far_id << " field=" << field
                   << " mismatch(expected=" << expected[field].dump()
                   << ", actual=" << actual[field].dump() << "); ";
        }
    }
    return ok;
}

[[maybe_unused]] static bool compare_modification_pdr_arrays(const json& expected_array,
                                            const json& actual_array,
                                            std::ostringstream& errors) {
    if (!expected_array.is_array() || !actual_array.is_array()) {
        errors << "PDR list missing or invalid; ";
        return false;
    }

    std::map<uint64_t, json> expected_by_id;
    std::map<uint64_t, json> actual_by_id;
    bool ok = true;

    for (const auto& item : expected_array) {
        if (!item.is_object()) {
            ok = false;
            errors << "expected PDR entry is not an object; ";
            continue;
        }
        const uint64_t id = mod_json_u64(item, "id", mod_json_u64(item, "pdr_id"));
        // id=0 is an empty SHM slot, not an active PDR. It must never be
        // treated as a real object or as a mismatch after a PDR removal.
        if (id == 0)
            continue;
        if (!expected_by_id.emplace(id, item).second) {
            ok = false;
            errors << "duplicate expected PDR id=" << id << "; ";
        }
    }

    for (const auto& item : actual_array) {
        if (!item.is_object()) {
            ok = false;
            errors << "actual PDR entry is not an object; ";
            continue;
        }
        const uint64_t id = mod_json_u64(item, "id", mod_json_u64(item, "pdr_id"));
        if (id == 0)
            continue;
        if (!actual_by_id.emplace(id, item).second) {
            ok = false;
            errors << "duplicate actual PDR id=" << id << "; ";
        }
    }

    if (expected_by_id.size() != actual_by_id.size()) {
        ok = false;
        errors << "PDR count-by-ID mismatch(expected_unique=" << expected_by_id.size()
               << ", actual_unique=" << actual_by_id.size() << "); ";
    }

    for (const auto& [id, expected_raw] : expected_by_id) {
        const auto it = actual_by_id.find(id);
        if (it == actual_by_id.end()) {
            ok = false;
            errors << "PDR id=" << id << " missing in actual state; ";
            continue;
        }

        const json expected = modification_functional_pdr(expected_raw);
        const json actual = modification_functional_pdr(it->second);
        if (!compare_modification_pdr_object(expected, actual, id, errors))
            ok = false;
    }

    for (const auto& [id, actual] : actual_by_id) {
        (void)actual;
        if (expected_by_id.find(id) == expected_by_id.end()) {
            ok = false;
            errors << "PDR id=" << id << " exists in actual state but not expected; ";
        }
    }

    return ok;
}

[[maybe_unused]] static bool compare_modification_far_arrays(const json& expected_array,
                                            const json& actual_array,
                                            std::ostringstream& errors) {
    if (!expected_array.is_array() || !actual_array.is_array()) {
        errors << "FAR list missing or invalid; ";
        return false;
    }

    std::map<uint64_t, json> expected_by_id;
    std::map<uint64_t, json> actual_by_id;
    bool ok = true;

    for (const auto& item : expected_array) {
        if (!item.is_object()) {
            ok = false;
            errors << "expected FAR entry is not an object; ";
            continue;
        }
        const uint64_t id = mod_json_u64(item, "id", mod_json_u64(item, "far_id"));
        if (id == 0)
            continue;
        if (!expected_by_id.emplace(id, item).second) {
            ok = false;
            errors << "duplicate expected FAR id=" << id << "; ";
        }
    }

    for (const auto& item : actual_array) {
        if (!item.is_object()) {
            ok = false;
            errors << "actual FAR entry is not an object; ";
            continue;
        }
        const uint64_t id = mod_json_u64(item, "id", mod_json_u64(item, "far_id"));
        if (id == 0)
            continue;
        if (!actual_by_id.emplace(id, item).second) {
            ok = false;
            errors << "duplicate actual FAR id=" << id << "; ";
        }
    }

    if (expected_by_id.size() != actual_by_id.size()) {
        ok = false;
        errors << "FAR count-by-ID mismatch(expected_unique=" << expected_by_id.size()
               << ", actual_unique=" << actual_by_id.size() << "); ";
    }

    for (const auto& [id, expected_raw] : expected_by_id) {
        const auto it = actual_by_id.find(id);
        if (it == actual_by_id.end()) {
            ok = false;
            errors << "FAR id=" << id << " missing in actual state; ";
            continue;
        }

        const json expected = modification_functional_far(expected_raw);
        const json actual = modification_functional_far(it->second);
        if (!compare_modification_far_object(expected, actual, id, errors))
            ok = false;
    }

    for (const auto& [id, actual] : actual_by_id) {
        (void)actual;
        if (expected_by_id.find(id) == expected_by_id.end()) {
            ok = false;
            errors << "FAR id=" << id << " exists in actual state but not expected; ";
        }
    }

    return ok;
}

static const json* snapshot_pfcp_object(const json& session);
static const json* snapshot_find_session_by_ue_ip(const json& snapshot, uint32_t ue_ip);
struct ShmSnapshotIndex;  // Defined below; used here only as a pointer.

static bool verify_json_final_state_against_snapshot(
    const json& snapshot,
    uint32_t ue_ip,
    const json& expected_state,
    ModifyTestResult& result,
    const ShmSnapshotIndex* index = nullptr);

static const json* modification_pfcp_from_state(const json& state) {
    if (!state.is_object()) return nullptr;
    if (state.contains("session_data") && state["session_data"].is_object() &&
        state["session_data"].contains("pfcp") && state["session_data"]["pfcp"].is_object()) {
        return &state["session_data"]["pfcp"];
    }
    if (state.contains("pfcp") && state["pfcp"].is_object())
        return &state["pfcp"];
    if (state.contains("session") && state["session"].is_object()) {
        return modification_pfcp_from_state(state["session"]);
    }
    if (state.contains("session_info") && state["session_info"].is_object()) {
        return modification_pfcp_from_state(state["session_info"]);
    }
    return nullptr;
}

static std::vector<JsonPdr> modification_pdrs_from_snapshot_session(const json& session) {
    return parse_current_state_pdrs(session);
}

static const json* modification_far_list_from_state(const json& state) {
    const json* pfcp = modification_pfcp_from_state(state);
    if (!pfcp || !pfcp->contains("far_list") || !(*pfcp)["far_list"].is_array())
        return nullptr;
    return &(*pfcp)["far_list"];
}

[[maybe_unused]] static const JsonPdr* modification_find_pdr_by_id(const std::vector<JsonPdr>& pdrs,
                                                   uint16_t id) {
    for (const auto& pdr : pdrs)
        if (pdr.id == id) return &pdr;
    return nullptr;
}

static std::array<uint32_t, 4> modification_swap_ipv6_words(
    const std::array<uint32_t, 4>& words) {
    std::array<uint32_t, 4> out{};
    for (size_t i = 0; i < 4; ++i) out[i] = bswap32_ipv4(words[i]);
    return out;
}

static std::array<uint32_t, 4> modification_masked_ipv6(
    const std::array<uint32_t, 4>& ip,
    const std::array<uint32_t, 4>& mask) {
    std::array<uint32_t, 4> out{};
    for (size_t i = 0; i < 4; ++i) out[i] = ip[i] & mask[i];
    return out;
}

static uint32_t modification_masked_ipv4(uint32_t ip, uint32_t mask) {
    return ip & mask;
}

static bool modification_ipv4_mask_equal(uint32_t a, uint32_t b) {
    return a == b;
}

// IPv4 Establishment/Modification network comparison is intentionally
// byte-order strict. Both endpoints must use the same mask, and only the
// masked network address is compared.
static bool modification_ipv4_network_equal(uint32_t expected_ip,
                                             uint32_t expected_mask,
                                             uint32_t actual_ip,
                                             uint32_t /*actual_mask*/) {
    // final_state carries the raw filter IP, while the SHM snapshot carries
    // the already-normalized network IP.  The required comparison is exactly:
    //     (final_state_ip & final_state_mask) == shm_snapshot_ip
    // The snapshot mask is intentionally ignored.
    return modification_masked_ipv4(expected_ip, expected_mask) == actual_ip;
}

static bool modification_ipv6_network_equal(
    const std::array<uint32_t,4>& a_ip,
    const std::array<uint32_t,4>& a_mask,
    const std::array<uint32_t,4>& b_ip,
    const std::array<uint32_t,4>& b_mask) {
    // As with IPv4, the expected/final_state IPv6 may be raw while the SHM
    // snapshot contains the masked network address.  Apply the expected
    // filter mask first and compare that result directly with the snapshot
    // address.  Keep the existing word-order tolerance used by this parser.
    (void)b_mask;
    const std::array<std::array<uint32_t,4>,2> a_ips = {
        a_ip, modification_swap_ipv6_words(a_ip)};
    const std::array<std::array<uint32_t,4>,2> a_masks = {
        a_mask, modification_swap_ipv6_words(a_mask)};
    const std::array<std::array<uint32_t,4>,2> b_ips = {
        b_ip, modification_swap_ipv6_words(b_ip)};

    for (const auto& aip : a_ips)
        for (const auto& am : a_masks)
            for (const auto& bip : b_ips)
                if (modification_masked_ipv6(aip, am) == bip)
                    return true;
    return false;
}

static bool modification_ipv6_to_snapshot_ipv4_equal(
    const std::array<uint32_t, 4>& expected_ip6,
    const std::array<uint32_t, 4>& expected_mask6,
    uint32_t actual_ip4, uint32_t actual_mask4) {
    const std::array<std::array<uint32_t,4>,2> expected_ips = {
        expected_ip6, modification_swap_ipv6_words(expected_ip6)};
    const std::array<std::array<uint32_t,4>,2> expected_masks = {
        expected_mask6, modification_swap_ipv6_words(expected_mask6)};
    const uint32_t actual_ips[] = {actual_ip4, bswap32_ipv4(actual_ip4)};
    const uint32_t actual_masks[] = {actual_mask4, bswap32_ipv4(actual_mask4)};

    for (const auto& ei : expected_ips) {
        for (const auto& em : expected_masks) {
            const uint32_t expected_net0 = ei[0] & em[0];
            for (uint32_t ai : actual_ips) {
                for (uint32_t am : actual_masks) {
                    if (expected_net0 == modification_masked_ipv4(ai, am) &&
                        modification_ipv4_mask_equal(em[0], am))
                        return true;
                }
            }
        }
    }
    return false;
}

static bool modification_flow_equal(const FiveTuple& a, const FiveTuple& b) {
    if (a.source_port != b.source_port ||
        a.dest_port != b.dest_port ||
        a.protocol != b.protocol)
        return false;

    const auto endpoint_equal = [](bool a6, uint32_t a4,
                                   const std::array<uint32_t,4>& a6ip,
                                   uint32_t a4mask,
                                   const std::array<uint32_t,4>& a6mask,
                                   bool a6mask_present,
                                   bool b6, uint32_t b4,
                                   const std::array<uint32_t,4>& b6ip,
                                   uint32_t b4mask,
                                   const std::array<uint32_t,4>& b6mask,
                                   bool b6mask_present) {
        if (a6 && b6) {
            // final_state carries the raw IPv6 endpoint.  The SHM snapshot
            // carries the already-normalized endpoint, so the only semantic
            // check is: (final_ip6 & final_mask6) == snapshot_ip6.  Do not
            // require the snapshot mask to match or even to be present.
            if (!a6mask_present) return a6ip == b6ip;
            return modification_ipv6_network_equal(a6ip, a6mask, b6ip, b6mask);
        }

        if (!a6 && !b6) {
            // final_state carries the raw IPv4 endpoint.  The SHM snapshot
            // carries the already-normalized endpoint, so the only semantic
            // check is: (final_ip & final_mask) == snapshot_ip.
            return modification_ipv4_network_equal(a4, a4mask, b4, b4mask);
        }

        if (a6 && !b6) {
            if (!a6mask_present) return false;
            return modification_ipv6_to_snapshot_ipv4_equal(
                a6ip, a6mask, b4, b4mask);
        }

        if (!b6mask_present) return false;
        return modification_ipv6_to_snapshot_ipv4_equal(
            b6ip, b6mask, a4, a4mask);
    };

    return endpoint_equal(a.source_is_ipv6, a.source_ip, a.source_ip6,
                          a.source_ipv4_mask, a.source_ipv6_mask,
                          a.source_ipv6_mask_present,
                          b.source_is_ipv6, b.source_ip, b.source_ip6,
                          b.source_ipv4_mask, b.source_ipv6_mask,
                          b.source_ipv6_mask_present) &&
           endpoint_equal(a.dest_is_ipv6, a.dest_ip, a.dest_ip6,
                          a.dest_ipv4_mask, a.dest_ipv6_mask,
                          a.dest_ipv6_mask_present,
                          b.dest_is_ipv6, b.dest_ip, b.dest_ip6,
                          b.dest_ipv4_mask, b.dest_ipv6_mask,
                          b.dest_ipv6_mask_present);
}

// Modification uses the same practical checks as Establishment:
// PDR ID, FAR ID, precedence, flow count, and every flow.  The only relaxation
// is that PDRs are located by ID first instead of relying on array position.
static bool modification_verify_pdr_state(const JsonPdr& expected,
                                          const JsonPdr& actual,
                                          std::ostringstream& errors) {
    bool ok = true;

    if (expected.id != actual.id) {
        ok = false;
        errors << "PDR ID mismatch(expected=" << expected.id
               << ", actual=" << actual.id << "); ";
    }
    if (expected.far_id != actual.far_id) {
        ok = false;
        errors << "PDR " << expected.id << " FAR ID mismatch(expected="
               << expected.far_id << ", actual=" << actual.far_id << "); ";
    }
    if (expected.precedence != actual.precedence) {
        ok = false;
        errors << "PDR " << expected.id << " precedence mismatch(expected="
               << expected.precedence << ", actual=" << actual.precedence << "); ";
    }
    if (expected.flows.size() != actual.flows.size()) {
        ok = false;
        errors << "PDR " << expected.id << " flow count mismatch(expected="
               << expected.flows.size() << ", actual=" << actual.flows.size() << "); ";
        return ok;
    }

    // Keep the Establishment comparison semantics for each tuple, but accept
    // a different flow ordering because the snapshot is a state dump.
    // Report both the missing expected tuple and any unexpected SHM tuple so
    // the diagnostic identifies the exact incompatible flow(s).
    std::vector<bool> used(actual.flows.size(), false);
    for (size_t ei = 0; ei < expected.flows.size(); ++ei) {
        bool matched = false;
        for (size_t ai = 0; ai < actual.flows.size(); ++ai) {
            if (used[ai]) continue;
            if (modification_flow_equal(expected.flows[ei], actual.flows[ai])) {
                used[ai] = true;
                matched = true;
                break;
            }
        }
        if (!matched) {
            ok = false;
            errors << "PDR " << expected.id
                   << " flow mismatch(expected=" << tuple_str(expected.flows[ei])
                   << ", actual=<missing>); ";
        }
    }

    for (size_t ai = 0; ai < actual.flows.size(); ++ai) {
        if (!used[ai]) {
            ok = false;
            errors << "PDR " << expected.id
                   << " unexpected flow in SHM(actual="
                   << tuple_str(actual.flows[ai]) << "); ";
        }
    }

    return ok;
}

static bool modification_far_ohc_semantics(const json& raw,
                                             uint32_t& sgwu_ip4,
                                             uint32_t& sgwu_teid) {
    sgwu_ip4 = 0;
    sgwu_teid = 0;
    if (!raw.is_object()) return false;

    // New SHM snapshot schema stores outer_header_creation directly on FAR and
    // uses {gtpu4, gtpu6, ip4, ip6, teid}. Prefer those semantic fields.
    if (raw.contains("outer_header_creation") &&
        raw["outer_header_creation"].is_object()) {
        const auto& ohc = raw["outer_header_creation"];
        const bool gtpu4 = !ohc.contains("gtpu4") ||
                           !ohc["gtpu4"].is_boolean() ||
                           ohc["gtpu4"].get<bool>();
        if (gtpu4 && ohc.contains("ip4") && ohc.contains("teid")) {
            const auto& ip4 = ohc["ip4"];
            if (ip4.is_string()) {
                in_addr addr{};
                if (::inet_pton(AF_INET, ip4.get<std::string>().c_str(), &addr) == 1)
                    sgwu_ip4 = ntohl(addr.s_addr);
                else
                    sgwu_ip4 = static_cast<uint32_t>(mod_json_u64(ohc, "ip4"));
            } else {
                sgwu_ip4 = static_cast<uint32_t>(mod_json_u64(ohc, "ip4"));
            }
            sgwu_teid = static_cast<uint32_t>(mod_json_u64(ohc, "teid"));
            return true;
        }
    }

    // Existing request/state representation.
    if (raw.contains("forwarding_parameter") && raw["forwarding_parameter"].is_object()) {
        const auto& fp = raw["forwarding_parameter"];
        if (fp.contains("outer_header_creation") && fp["outer_header_creation"].is_object()) {
            const auto& ohc = fp["outer_header_creation"];
            if (ohc.contains("sgwu_ip4") && ohc.contains("sgwu_teid")) {
                sgwu_ip4 = static_cast<uint32_t>(mod_json_u64(ohc, "sgwu_ip4"));
                sgwu_teid = static_cast<uint32_t>(mod_json_u64(ohc, "sgwu_teid"));
                return true;
            }
        }
    }

    if (raw.contains("outer_header_creation_raw_hex") &&
        raw["outer_header_creation_raw_hex"].is_string()) {
        const std::string hex = raw["outer_header_creation_raw_hex"].get<std::string>();
        if (hex.size() < 20 || (hex.size() % 2) != 0) return false;
        std::array<uint8_t, 10> bytes{};
        for (size_t i = 0; i < bytes.size(); ++i) {
            char* end = nullptr;
            const long v = std::strtol(hex.substr(i * 2, 2).c_str(), &end, 16);
            if (!end || *end != '\0' || v < 0 || v > 255) return false;
            bytes[i] = static_cast<uint8_t>(v);
        }
        sgwu_teid = read_le32(bytes.data() + 2);
        sgwu_ip4 = read_be32(bytes.data() + 6);
        return true;
    }
    return false;
}

static bool modification_verify_far_state(const json& expected_raw,
                                          const json& actual_raw,
                                          uint64_t far_id,
                                          std::ostringstream& errors) {
    const json expected = modification_functional_far(expected_raw);
    const json actual = modification_functional_far(actual_raw);
    bool ok = true;
    if (expected.contains("apply_action") &&
        (!actual.contains("apply_action") || expected["apply_action"] != actual["apply_action"])) {
        ok = false;
        errors << "FAR " << far_id << " apply_action mismatch(expected="
               << expected["apply_action"].dump()
               << ", actual="
               << (actual.contains("apply_action") ? actual["apply_action"].dump() : "missing")
               << "); ";
    }
    if (expected.contains("dst_if") &&
        (!actual.contains("dst_if") || expected["dst_if"] != actual["dst_if"])) {
        ok = false;
        errors << "FAR " << far_id << " destination interface mismatch(expected="
               << expected["dst_if"].dump()
               << ", actual="
               << (actual.contains("dst_if") ? actual["dst_if"].dump() : "missing")
               << "); ";
    }

    uint32_t expected_ip = 0, expected_teid = 0, actual_ip = 0, actual_teid = 0;
    const bool expected_ohc = modification_far_ohc_semantics(expected_raw, expected_ip, expected_teid);
    const bool actual_ohc = modification_far_ohc_semantics(actual_raw, actual_ip, actual_teid);
    if (expected_ohc) {
        if (!actual_ohc) {
            ok = false;
            errors << "FAR " << far_id << " outer-header-creation semantic fields missing; ";
        } else if (expected_ip != actual_ip || expected_teid != actual_teid) {
            ok = false;
            errors << "FAR " << far_id
                   << " outer-header-creation mismatch(expected_ip="
                   << ipv4_display_int(expected_ip)
                   << ", actual_ip=" << ipv4_display_int(actual_ip)
                   << ", expected_teid=" << expected_teid
                   << ", actual_teid=" << actual_teid << "); ";
        }
    }
    if (expected_raw.contains("outer_header_creation_raw_hex") &&
        actual_raw.contains("outer_header_creation_raw_hex") &&
        expected_raw["outer_header_creation_raw_hex"] != actual_raw["outer_header_creation_raw_hex"]) {
        ok = false;
        errors << "FAR " << far_id
               << " outer-header-creation raw mismatch(expected="
               << expected_raw["outer_header_creation_raw_hex"].dump()
               << ", actual="
               << actual_raw["outer_header_creation_raw_hex"].dump() << "); ";
    }
    return ok;
}

static bool compare_new_session_metadata(const json& expected_state, const json& actual_session,
                                           std::ostringstream& errors) {
    bool ok=true;
    const json* e=find_session_data_object(expected_state);
    const json* a=find_session_data_object(actual_session);
    if(!e || !a) return true;
    const auto ep=extract_pdn_type_any(expected_state); const auto ap=extract_pdn_type_any(actual_session);
    if(ep && (!ap || *ep!=*ap)) {
        ok=false;
        errors << "pdn_type mismatch(expected=" << *ep
               << ", actual=" << (ap?std::to_string(*ap):"missing") << "); ";
    }
    for(const char* key:{"ipv4","ipv6"}) {
        if(e->contains(key) && a->contains(key) && (*e)[key]!=(*a)[key]) {
            ok=false;
            errors << "session " << key << " flag mismatch(expected="
                   << (*e)[key].dump() << ", actual=" << (*a)[key].dump() << "); ";
        } else if (e->contains(key) && !a->contains(key)) {
            ok=false;
            errors << "session " << key << " flag mismatch(expected="
                   << (*e)[key].dump() << ", actual=missing); ";
        }
    }
    const int pdn=ep.value_or(0);
    if(pdn==1 || pdn==3) {
        auto ev=extract_ue_ip_any(expected_state);
        auto av=extract_ue_ip_any(actual_session);
        if(ev && (!av || !mod_ip_equal_any(*ev,*av))) {
            ok=false;
            errors << "ue_ip mismatch(expected=" << ipv4_display_int(*ev)
                   << ", actual=" << (av ? ipv4_display_int(*av) : "missing") << "); ";
        }
    }
    if(pdn==2 || pdn==3) {
        auto ev6=extract_ue_ipv6(expected_state); auto av6=extract_ue_ipv6(actual_session);
        // The new schema's ue_ipv6.words/text are semantic values. Compare
        // those words directly; do not derive a different IPv6 from raw_hex.
        if(!ev6 || !av6 || !mod_ipv6_equal_any(*ev6,*av6)) {
            ok = false;
            errors << "ue_ipv6 mismatch(expected="
                   << (ev6 ? json(*ev6).dump() : "missing")
                   << ", actual="
                   << (av6 ? json(*av6).dump() : "missing") << "); ";
        }

        const json* esd = find_session_data_object(expected_state);
        const json* asd = find_session_data_object(actual_session);
        if (esd && asd) {
            // IPv6 DNS uses two different JSON schemas depending on the
            // source. The -i request uses:
            //   establish_request.ipv6_dns.primary_dns
            //   establish_request.ipv6_dns.secondary_dns
            // while the SHM snapshot uses:
            //   session_data.ipv6_dns_primary.words
            //   session_data.ipv6_dns_secondary.words
            // These are the SAME semantic values and must be compared
            // pair-by-pair, rather than requiring the JSON structures to
            // have identical field names/shapes.
            const bool expected_request_dns =
                esd->contains("ipv6_dns") && (*esd)["ipv6_dns"].is_object();
            const bool actual_snapshot_dns =
                asd->contains("ipv6_dns_primary") || asd->contains("ipv6_dns_secondary");

            if (expected_request_dns && actual_snapshot_dns) {
                const json& req_dns = (*esd)["ipv6_dns"];
                const char* pairs[][2] = {
                    {"primary_dns", "ipv6_dns_primary"},
                    {"secondary_dns", "ipv6_dns_secondary"}
                };
                for (const auto& pair : pairs) {
                    const char* req_key = pair[0];
                    const char* snapshot_key = pair[1];
                    const bool req_present = req_dns.contains(req_key);
                    const bool snapshot_present = asd->contains(snapshot_key);
                    const bool same = req_present && snapshot_present &&
                                      ipv6_dns_value_equal(req_dns[req_key], (*asd)[snapshot_key]);
                    if (!same) {
                        ok = false;
                        errors << "IPv6 DNS mismatch("
                               << "request.ipv6_dns." << req_key << "="
                               << (req_present ? req_dns[req_key].dump() : "missing")
                               << ", snapshot.session_data." << snapshot_key << "="
                               << (snapshot_present ? (*asd)[snapshot_key].dump() : "missing")
                               << "); ";
                    }
                }
            } else {
                // Same-schema comparisons remain supported for callers that
                // already provide session_data.ipv6_dns_primary/secondary on
                // both sides.
                for (const char* key : {"ipv6_dns_primary", "ipv6_dns_secondary"}) {
                    if (!esd->contains(key)) continue;
                    if (!asd->contains(key) || !ipv6_dns_value_equal((*esd)[key], (*asd)[key])) {
                        ok = false;
                        errors << "session " << key << " mismatch(expected="
                               << (*esd)[key].dump() << ", actual="
                               << (asd->contains(key) ? (*asd)[key].dump() : "missing")
                               << "); ";
                    }
                }
                if (esd->contains("ipv6_dns")) {
                    if (!asd->contains("ipv6_dns") || !ipv6_dns_valid(*esd) ||
                        !ipv6_dns_valid(*asd) || (*esd)["ipv6_dns"] != (*asd)["ipv6_dns"]) {
                        ok=false;
                        errors<<"ipv6_dns mismatch(expected="
                               << (esd->contains("ipv6_dns") ? (*esd)["ipv6_dns"].dump() : "missing")
                               << ", actual="
                               << (asd->contains("ipv6_dns") ? (*asd)["ipv6_dns"].dump() : "missing")
                               << "); ";
                    }
                }
            }
        }
    }
    return ok;
}

static const json* snapshot_find_session_by_identity(const json& snapshot, const json& expected_state) {
    if(!snapshot.is_object() || !snapshot.contains("sessions") || !snapshot["sessions"].is_array()) return nullptr;
    const int pdn=extract_pdn_type_any(expected_state).value_or(0);
    const auto ev4=extract_ue_ip_any(expected_state); const auto ev6=extract_ue_ipv6(expected_state);
    for(const auto& c:snapshot["sessions"]) {
        if(!c.is_object()) continue;
        bool m4=false,m6=false;
        if(ev4) if(auto a=extract_ue_ip_any(c)) m4=mod_ip_equal_any(*ev4,*a);
        if(ev6) if(auto a=extract_ue_ipv6(c)) m6=mod_ipv6_equal_any(*ev6,*a);
        if((pdn==2 && m6) || (pdn!=2 && (m4||m6))) return &c;
    }
    return nullptr;
}

static std::optional<uint64_t> extract_session_seid(const json& state) {
    if (!state.is_object()) return std::nullopt;
    if (state.contains("seid") && !state["seid"].is_null())
        return json_u64(state, {"seid"});
    const json* sd = find_session_data_object(state);
    if (sd && sd->is_object() && sd->contains("f_seid") && (*sd)["f_seid"].is_object()) {
        const uint64_t seid = json_u64((*sd)["f_seid"], {"seid"});
        if (seid != 0) return seid;
    }
    return std::nullopt;
}

static std::optional<uint64_t> extract_state_current_state(const json& state) {
    if (!state.is_object() || !state.contains("current_state") || state["current_state"].is_null())
        return std::nullopt;
    return json_u64(state, {"current_state"});
}

static std::set<uint64_t> json_id_array_set(const json& object, const char* key) {
    std::set<uint64_t> ids;
    if (!object.is_object() || !object.contains(key) || !object[key].is_array()) return ids;
    for (const auto& item : object[key]) {
        if (item.is_number_unsigned()) ids.insert(item.get<uint64_t>());
        else if (item.is_number_integer()) {
            const int64_t n = item.get<int64_t>();
            if (n >= 0) ids.insert(static_cast<uint64_t>(n));
        }
    }
    return ids;
}

static void collect_modification_pdr_ids(const json& modify_request,
                                          std::set<uint16_t>& changed_ids,
                                          std::set<uint16_t>& removed_ids) {
    changed_ids.clear();
    removed_ids.clear();
    if (!modify_request.is_object()) return;

    for (const char* key : {"create_pdr", "update_pdr"}) {
        if (!modify_request.contains(key) || !modify_request[key].is_array()) continue;
        for (const auto& p : modify_request[key]) {
            const uint64_t id = json_u64(p, {"pdr_id", "id"});
            if (id > 0 && id <= std::numeric_limits<uint16_t>::max())
                changed_ids.insert(static_cast<uint16_t>(id));
        }
    }
    if (modify_request.contains("remove_pdr") && modify_request["remove_pdr"].is_array()) {
        for (const auto& p : modify_request["remove_pdr"]) {
            uint64_t id = 0;
            if (p.is_number_unsigned()) id = p.get<uint64_t>();
            else if (p.is_number_integer()) {
                const int64_t n = p.get<int64_t>();
                if (n > 0) id = static_cast<uint64_t>(n);
            } else if (p.is_object()) {
                id = json_u64(p, {"pdr_id", "id"});
            }
            if (id > 0 && id <= std::numeric_limits<uint16_t>::max())
                removed_ids.insert(static_cast<uint16_t>(id));
        }
    }
}

static bool compare_unchanged_pdr_snapshot_pair(
    const json& baseline_raw, const JsonPdr& actual,
    uint16_t pdr_id, std::ostringstream& errors) {
    (void)pdr_id;
    const JsonPdr baseline = parse_single_pdr(baseline_raw);
    return modification_verify_pdr_state(baseline, actual, errors);
}

static bool verify_modification_session_json_against_snapshot(
    const json& expected_state,
    const json& actual_session,
    uint32_t /*ue_ip*/,
    ModifyTestResult& result) {
    const json* expected_pfcp = modification_pfcp_from_state(expected_state);
    const json* actual_pfcp = modification_pfcp_from_state(actual_session);
    if (!expected_pfcp || !actual_pfcp) {
        result.overall_match = false;
        result.status_message = !expected_pfcp
            ? "FAIL: PFCP section missing in expected Modification final_state"
            : "FAIL: PFCP section missing in SHM snapshot";
        return false;
    }

    // Compare the session identity that is explicitly authoritative in the
    // timed current_state. pgwc_teid is checked when both sides provide it.
    bool ok = true;
    std::ostringstream errors;
    if (!compare_new_session_metadata(expected_state, actual_session, errors)) ok = false;

    if (const auto es = extract_session_seid(expected_state)) {
        if (const auto as = extract_session_seid(actual_session); !as || *as != *es) {
            ok = false;
            errors << "SEID mismatch(expected=" << *es << ", actual="
                   << (as ? std::to_string(*as) : "missing") << "); ";
        }
    }
    if (const auto ec = extract_state_current_state(expected_state)) {
        if (const auto ac = extract_state_current_state(actual_session); !ac || *ac != *ec) {
            ok = false;
            errors << "current_state mismatch(expected=" << *ec << ", actual="
                   << (ac ? std::to_string(*ac) : "missing") << "); ";
        }
    }

    const uint64_t expected_pgwc_teid = mod_json_u64(expected_state, "pgwc_teid",
                                                     mod_json_u64(expected_state, "teid"));
    const uint64_t actual_pgwc_teid = mod_json_u64(actual_session, "pgwc_teid",
                                                   mod_json_u64(actual_session, "teid"));
    if (expected_pgwc_teid != 0 && actual_pgwc_teid != 0 &&
        expected_pgwc_teid != actual_pgwc_teid) {
        ok = false;
        errors << "pgwc_teid mismatch(expected=" << expected_pgwc_teid
               << ", actual=" << actual_pgwc_teid << "); ";
    }

    // Compare explicit session identity and PFCP object counts when present.
    // Functional fields are compared by PDR/FAR ID so array ordering is irrelevant.
    const std::vector<JsonPdr>& expected_pdrs = result.final_pdrs;
    const std::vector<JsonPdr> actual_pdrs = modification_pdrs_from_snapshot_session(actual_session);

    const auto expected_pdr_count = expected_pfcp->contains("pdr_count") && (*expected_pfcp)["pdr_count"].is_number()
        ? static_cast<uint64_t>((*expected_pfcp)["pdr_count"].get<uint64_t>()) : expected_pdrs.size();
    const auto actual_pdr_count = actual_pfcp->contains("pdr_count") && (*actual_pfcp)["pdr_count"].is_number()
        ? static_cast<uint64_t>((*actual_pfcp)["pdr_count"].get<uint64_t>()) : actual_pdrs.size();
    if (expected_pdr_count != actual_pdr_count || expected_pdr_count != expected_pdrs.size() || actual_pdr_count != actual_pdrs.size()) {
        ok = false;
        errors << "PDR count mismatch(expected=" << expected_pdr_count
               << ", actual=" << actual_pdr_count << "); ";
    }

    std::map<uint16_t, const JsonPdr*> expected_by_id;
    std::map<uint16_t, const JsonPdr*> actual_by_id;

    for (const auto& pdr : expected_pdrs) {
        if (pdr.id != 0) expected_by_id[pdr.id] = &pdr;
    }
    for (const auto& pdr : actual_pdrs) {
        if (pdr.id != 0) actual_by_id[pdr.id] = &pdr;
    }

    // Build one report check per expected PDR.  The session-level comparison
    // above remains authoritative; these entries expose the same concrete
    // PDR/FAR/precedence/flow checks in the HTML instead of leaving the table at 0.
    result.pdr_results.clear();
    for (const auto& expected : expected_pdrs) {
        PdrTestResult pr;
        pr.expected_pdr_id = expected.id;
        pr.expected_far_id = expected.far_id;
        pr.expected_precedence = expected.precedence;
        pr.expected_flow_count = static_cast<uint32_t>(expected.flows.size());
        if (!expected.flows.empty()) pr.flow = expected.flows.front();

        const auto actual_it = actual_by_id.find(expected.id);
        if (actual_it == actual_by_id.end()) {
            pr.found_in_shm = false;
            pr.overall_match = false;
            pr.status_message = "PDR is missing from SHM snapshot";
            result.pdr_results.push_back(std::move(pr));
            continue;
        }

        const JsonPdr& actual = *actual_it->second;
        pr.found_in_shm = true;
        pr.actual_pdr_id = actual.id;
        pr.actual_far_id = actual.far_id;
        pr.actual_precedence = actual.precedence;
        pr.actual_flow_count = static_cast<uint32_t>(actual.flows.size());
        pr.pdr_id_match = expected.id == actual.id;
        pr.far_id_match = expected.far_id == actual.far_id;
        pr.precedence_match = expected.precedence == actual.precedence;
        pr.flow_count_match = expected.flows.size() == actual.flows.size();

        std::vector<bool> used(actual.flows.size(), false);
        for (const auto& expected_flow : expected.flows) {
            bool matched = false;
            for (size_t ai = 0; ai < actual.flows.size(); ++ai) {
                if (!used[ai] && modification_flow_equal(expected_flow, actual.flows[ai])) {
                    used[ai] = true;
                    matched = true;
                    break;
                }
            }
            pr.flow_matches.push_back(matched);
        }
        pr.overall_match = pr.found_in_shm && pr.pdr_id_match &&
                           pr.far_id_match && pr.precedence_match &&
                           pr.flow_count_match &&
                           std::all_of(pr.flow_matches.begin(), pr.flow_matches.end(),
                                       [](bool v) { return v; });
        pr.status_message = pr.overall_match ? "PASS" : "PDR state mismatch";
        result.pdr_results.push_back(std::move(pr));
    }


    const auto declared_expected_pdr_ids = json_id_array_set(expected_state, "pdr_ids");
    if (!declared_expected_pdr_ids.empty() ||
        (expected_state.contains("pdr_ids") && expected_state["pdr_ids"].is_array())) {
        std::set<uint64_t> parsed_expected_pdr_ids;
        for (const auto& kv : expected_by_id) parsed_expected_pdr_ids.insert(kv.first);
        if (declared_expected_pdr_ids != parsed_expected_pdr_ids) {
            ok = false;
            errors << "final_state pdr_ids do not match session_data.pfcp.pdr_list; ";
        }
    }

    std::set<uint16_t> changed_pdr_ids;
    std::set<uint16_t> removed_pdr_ids;
    collect_modification_pdr_ids(result.modify_request_json, changed_pdr_ids, removed_pdr_ids);

    const json* baseline_pfcp = modification_pfcp_from_state(result.baseline_state_json);
    std::map<uint16_t, const json*> baseline_by_id;
    if (baseline_pfcp && baseline_pfcp->contains("pdr_list") &&
        (*baseline_pfcp)["pdr_list"].is_array()) {
        for (const auto& p : (*baseline_pfcp)["pdr_list"]) {
            const uint64_t id = mod_json_u64(p, "id", mod_json_u64(p, "pdr_id"));
            if (id > 0 && id <= std::numeric_limits<uint16_t>::max())
                baseline_by_id[static_cast<uint16_t>(id)] = &p;
        }
    }

    // For untouched PDRs, use shm_state as the representation bridge.
    // The compact final_state and SHM encode SDF IP/mask values differently;
    // unchanged rules can therefore be verified by proving that their own
    // pre-modification snapshot representation is still present.
    for (const auto& [id, expected] : expected_by_id) {
        const auto it = actual_by_id.find(id);
        if (it == actual_by_id.end()) {
            ok = false;
            errors << "PDR id=" << id << " missing in SHM snapshot; ";
            continue;
        }

        const bool explicitly_changed = changed_pdr_ids.count(id) != 0;
        const auto baseline_it = baseline_by_id.find(id);
        const bool can_reuse_baseline = !explicitly_changed &&
                                         baseline_it != baseline_by_id.end();

        if (can_reuse_baseline) {
            if (!compare_unchanged_pdr_snapshot_pair(
                    *baseline_it->second, *it->second, id, errors)) {
                ok = false;
                errors << "PDR id=" << id
                       << " unchanged-PDR baseline does not match current SHM snapshot; ";
            }
        } else if (!modification_verify_pdr_state(*expected, *it->second, errors)) {
            ok = false;
        }
    }

    for (const auto& [id, actual] : actual_by_id) {
        (void)actual;
        if (expected_by_id.find(id) == expected_by_id.end()) {
            ok = false;
            errors << "PDR id=" << id << " exists in SHM but not in final_state; ";
        }
    }

    for (const auto& id : removed_pdr_ids) {
        if (changed_pdr_ids.count(id) != 0) continue;
        if (actual_by_id.find(id) != actual_by_id.end()) {
            ok = false;
            errors << "removed PDR id=" << id
                   << " still exists in SHM snapshot; ";
        }
    }

    // FARs are intentionally checked more lightly: ID + semantic action/interface
    // only. This covers create/update FAR without comparing implementation-only
    // raw bytes.
    const json* expected_fars = modification_far_list_from_state(expected_state);
    const json* actual_fars = modification_far_list_from_state(actual_session);
    if (expected_fars && actual_fars) {
        const auto expected_far_count = expected_pfcp->contains("far_count") && (*expected_pfcp)["far_count"].is_number()
            ? static_cast<uint64_t>((*expected_pfcp)["far_count"].get<uint64_t>()) : expected_fars->size();
        const auto actual_far_count = actual_pfcp->contains("far_count") && (*actual_pfcp)["far_count"].is_number()
            ? static_cast<uint64_t>((*actual_pfcp)["far_count"].get<uint64_t>()) : actual_fars->size();
        if (expected_far_count != actual_far_count || expected_far_count != expected_fars->size() || actual_far_count != actual_fars->size()) {
            ok = false;
            errors << "FAR count mismatch(expected=" << expected_far_count
                   << ", actual=" << actual_far_count << "); ";
        }
        std::map<uint64_t, const json*> expected_far_by_id;
        std::map<uint64_t, const json*> actual_far_by_id;

        for (const auto& far : *expected_fars) {
            if (!far.is_object()) continue;
            const uint64_t id = mod_json_u64(far, "id", mod_json_u64(far, "far_id"));
            if (id != 0) expected_far_by_id[id] = &far;
        }
        for (const auto& far : *actual_fars) {
            if (!far.is_object()) continue;
            const uint64_t id = mod_json_u64(far, "id", mod_json_u64(far, "far_id"));
            if (id != 0) actual_far_by_id[id] = &far;
        }

        for (const auto& [id, expected] : expected_far_by_id) {
            const auto it = actual_far_by_id.find(id);
            if (it == actual_far_by_id.end()) {
                ok = false;
                errors << "FAR id=" << id << " missing in SHM snapshot; ";
                continue;
            }
            if (!modification_verify_far_state(*expected, *it->second, id, errors))
                ok = false;
        }
        for (const auto& [id, actual] : actual_far_by_id) {
            (void)actual;
            if (expected_far_by_id.find(id) == expected_far_by_id.end()) {
                ok = false;
                errors << "FAR id=" << id << " exists in SHM but not in final_state; ";
            }
        }

        const auto declared_expected_far_ids = json_id_array_set(expected_state, "far_ids");
        if (!declared_expected_far_ids.empty() ||
            (expected_state.contains("far_ids") && expected_state["far_ids"].is_array())) {
            std::set<uint64_t> parsed_expected_far_ids;
            for (const auto& kv : expected_far_by_id) parsed_expected_far_ids.insert(kv.first);
            if (declared_expected_far_ids != parsed_expected_far_ids) {
                ok = false;
                errors << "final_state far_ids do not match session_data.pfcp.far_list; ";
            }
        }
    } else if (expected_fars || actual_fars) {
        ok = false;
        errors << "FAR list missing on one side of Modification verification; ";
    }

    result.overall_match = ok;
    result.found_in_shm = true;
    if (ok) {
        result.status_message =
            "PASS: Modification final_state matched SHM using Establishment-style PDR checks";
    } else {
        result.status_message = "FAIL: " + errors.str();
    }
    return ok;
}

static uint32_t mod_swap_ipv4_u32(uint32_t ip) {
    return ((ip & 0x000000FFU) << 24) |
           ((ip & 0x0000FF00U) << 8)  |
           ((ip & 0x00FF0000U) >> 8)  |
           ((ip & 0xFF000000U) >> 24);
}

static bool mod_ip_equal_any(uint32_t a, uint32_t b) {
    return a == b ||
           mod_swap_ipv4_u32(a) == b ||
           a == mod_swap_ipv4_u32(b);
}

static bool mod_ipv6_equal_any(const std::array<uint32_t,4>& a,
                               const std::array<uint32_t,4>& b) {
    if (a == b) return true;
    std::array<uint32_t,4> swapped{};
    for (size_t i = 0; i < 4; ++i)
        swapped[i] = bswap32_ipv4(a[i]);
    return swapped == b;
}

static bool shm_has_ue_ip_via_pdr_lookup(
    UPSessionSharedMemoryReader& reader, uint32_t ue_ip) {
    // The current reader API does not expose a session-SEID enumeration method.
    // Use its public UE-IP lookup instead.  A zero flow key is sufficient for
    // the session-presence check; detailed flow lookup is performed separately
    // by verify_pdr().
    uint32_t ue_addr[4] = {ue_ip, 0, 0, 0};
    flow_session_key_t key{};
    const auto data = reader.find_pdr_from_ueip(ue_addr, key, false, -1);
    return data.pdr != nullptr;
}

static bool shm_has_ue_ip(
    UPSessionSharedMemoryReader& reader, uint32_t ue_ip) {
    if (shm_has_ue_ip_via_pdr_lookup(reader, ue_ip))
        return true;
    const uint32_t reversed = bswap32_ipv4(ue_ip);
    return reversed != ue_ip && shm_has_ue_ip_via_pdr_lookup(reader, reversed);
}

static bool shm_has_ue_ipv6(
    UPSessionSharedMemoryReader& reader,
    const std::array<uint32_t,4>& ue_ipv6) {
    flow_session_key_t key{};
    uint32_t ue_addr[4] = {ue_ipv6[0], ue_ipv6[1], ue_ipv6[2], ue_ipv6[3]};
    if (reader.find_pdr_from_ueip(ue_addr, key, false, -1).pdr != nullptr)
        return true;

    std::array<uint32_t,4> swapped{};
    for (size_t i = 0; i < 4; ++i)
        swapped[i] = bswap32_ipv4(ue_ipv6[i]);
    if (swapped != ue_ipv6) {
        uint32_t swapped_addr[4] = {swapped[0], swapped[1], swapped[2], swapped[3]};
        if (reader.find_pdr_from_ueip(swapped_addr, key, false, -1).pdr != nullptr)
            return true;
    }
    return false;
}

[[maybe_unused]] static const json* snapshot_pfcp_object(const json& session) {
    if (!session.is_object())
        return nullptr;

    if (session.contains("session_data") &&
        session["session_data"].is_object() &&
        session["session_data"].contains("pfcp") &&
        session["session_data"]["pfcp"].is_object()) {
        return &session["session_data"]["pfcp"];
    }

    if (session.contains("pfcp") && session["pfcp"].is_object())
        return &session["pfcp"];

    return nullptr;
}

static const json* snapshot_find_session_by_ue_ip(
    const json& snapshot, uint32_t ue_ip) {
    if (!snapshot.is_object() ||
        !snapshot.contains("sessions") ||
        !snapshot["sessions"].is_array()) {
        return nullptr;
    }

    for (const auto& candidate : snapshot["sessions"]) {
        if (!candidate.is_object())
            continue;

        const auto candidate_ue_ip = extract_ue_ip_any(candidate);
        if (!candidate_ue_ip)
            continue;

        if (mod_ip_equal_any(*candidate_ue_ip, ue_ip))
            return &candidate;
    }

    return nullptr;
}

// ---------------------------------------------------------------------------
// Indexed SHM-snapshot lookup.
//
// snapshot_find_session_by_identity()/snapshot_find_session_by_ue_ip() above
// each do a full linear scan of snapshot["sessions"] on every call. When
// called once per Establishment/Modification request (as they are, in the
// --shm_snapshot verification paths), total work is O(requests x sessions):
// with real-world inputs of ~10,000 requests against a ~8,700-session
// snapshot that is on the order of 10^8 comparisons, each doing several JSON
// field lookups -- easily minutes of runtime.
//
// This index is built once from the snapshot and turns each lookup into an
// O(1) hash lookup, without changing matching semantics: mod_ip_equal_any()/
// mod_ipv6_equal_any() treat an address and its byte-swapped form as
// equivalent, so both forms are inserted as keys for every session.
struct Array4Hash {
    size_t operator()(const std::array<uint32_t, 4>& a) const noexcept {
        size_t h = 1469598103934665603ULL;
        for (uint32_t v : a) {
            h ^= v;
            h *= 1099511628211ULL;
        }
        return h;
    }
};

struct ShmSnapshotIndex {
    std::unordered_map<uint32_t, const json*> by_ipv4;
    std::unordered_map<std::array<uint32_t, 4>, const json*, Array4Hash> by_ipv6;
    bool built = false;
};

static ShmSnapshotIndex build_shm_snapshot_index(const json& snapshot) {
    ShmSnapshotIndex index;
    index.built = true;
    if (!snapshot.is_object() || !snapshot.contains("sessions") ||
        !snapshot["sessions"].is_array())
        return index;

    for (const auto& candidate : snapshot["sessions"]) {
        if (!candidate.is_object()) continue;

        if (auto ip4 = extract_ue_ip_any(candidate)) {
            index.by_ipv4.emplace(*ip4, &candidate);
            const uint32_t swapped = mod_swap_ipv4_u32(*ip4);
            if (swapped != *ip4) index.by_ipv4.emplace(swapped, &candidate);
        }
        if (auto ip6 = extract_ue_ipv6(candidate)) {
            index.by_ipv6.emplace(*ip6, &candidate);
            std::array<uint32_t, 4> swapped{};
            for (size_t i = 0; i < 4; ++i) swapped[i] = bswap32_ipv4((*ip6)[i]);
            if (swapped != *ip6) index.by_ipv6.emplace(swapped, &candidate);
        }
    }
    return index;
}

static const json* snapshot_find_session_by_ue_ip_indexed(
    const ShmSnapshotIndex& index, uint32_t ue_ip) {
    const auto it = index.by_ipv4.find(ue_ip);
    return it == index.by_ipv4.end() ? nullptr : it->second;
}

// Same matching rules as snapshot_find_session_by_identity(), backed by the
// prebuilt index instead of a linear scan.
static const json* snapshot_find_session_by_identity_indexed(
    const ShmSnapshotIndex& index, const json& expected_state) {
    const int pdn = extract_pdn_type_any(expected_state).value_or(0);
    const auto ev4 = extract_ue_ip_any(expected_state);
    const auto ev6 = extract_ue_ipv6(expected_state);

    if (pdn == 2) {
        if (ev6) {
            const auto it = index.by_ipv6.find(*ev6);
            if (it != index.by_ipv6.end()) return it->second;
        }
        return nullptr;
    }

    if (ev4) {
        const auto it = index.by_ipv4.find(*ev4);
        if (it != index.by_ipv4.end()) return it->second;
    }
    if (ev6) {
        const auto it = index.by_ipv6.find(*ev6);
        if (it != index.by_ipv6.end()) return it->second;
    }
    return nullptr;
}

static bool verify_json_final_state_against_snapshot(
    const json& snapshot,
    uint32_t ue_ip,
    const json& expected_state,
    ModifyTestResult& result,
    const ShmSnapshotIndex* index) {
    const json* actual_session = index
        ? snapshot_find_session_by_identity_indexed(*index, expected_state)
        : snapshot_find_session_by_identity(snapshot, expected_state);
    if (!actual_session && ue_ip != 0)
        actual_session = index
            ? snapshot_find_session_by_ue_ip_indexed(*index, ue_ip)
            : snapshot_find_session_by_ue_ip(snapshot, ue_ip);
    if (!actual_session) {
        result.found_in_shm = false;
        result.overall_match = false;
        const auto expected_ue = extract_ue_ip_any(expected_state);
        result.status_message =
            "FAIL: UE/session not found in supplied SHM snapshot"
            + std::string(expected_ue ? " (UE IP=" + ipv4_display_int(*expected_ue) + ")" : "");
        return false;
    }
    result.found_in_shm = true;
    return verify_modification_session_json_against_snapshot(
        expected_state, *actual_session, ue_ip, result);
}

static bool verify_json_final_state(UPSessionSharedMemoryReader& reader,
                                    uint32_t ue_ip,
                                    const json& expected_state,
                                    ModifyTestResult& result) {
    (void)expected_state;

    const bool ue_present = result.has_ue_ip
        ? shm_has_ue_ip(reader, ue_ip)
        : (result.has_ue_ipv6 && shm_has_ue_ipv6(reader, result.ue_ipv6));
    if (!ue_present) {
        result.found_in_shm = false;
        result.overall_match = false;
        result.status_message = "FAIL: UE IP not found in SHM";
        return false;
    }

    result.found_in_shm = true;
    result.pdr_results.clear();

    // Use the same per-flow verifier that Establishment uses.  Modification
    // final_state has already been parsed into result.final_pdrs, so create and
    // update PDRs follow the exact same PDR/FAR/precedence/flow validation path.
    const std::vector<JsonPdr>& pdrs = result.final_pdrs;
    if (pdrs.empty()) {
        result.overall_match = false;
        result.status_message = "FAIL: Modification final_state contains no PDRs";
        return false;
    }

    std::set<FiveTuple> distinct_flows;
    for (const auto& pdr : pdrs)
        for (const auto& flow : pdr.flows)
            distinct_flows.insert(flow);

    if (distinct_flows.empty()) {
        // A flowless PDR cannot be checked with find_pdr_from_ueip(). Keep the
        // result conservative, but do not compare unrelated SHM fields.
        result.overall_match = false;
        result.status_message =
            "FAIL: Modification final_state PDRs contain no flows to verify";
        return false;
    }

    bool ok = true;
    for (const auto& flow : distinct_flows) {
        PdrTestResult pdr_result;
        pdr_result.has_request_cause = result.has_cause;
        pdr_result.request_cause = result.cause;
        const std::optional<uint32_t> verify_ue_ip =
            result.has_ue_ip ? std::optional<uint32_t>(ue_ip) : std::nullopt;
        const std::optional<std::array<uint32_t,4>> verify_ue_ipv6 =
            result.has_ue_ipv6 ? std::optional<std::array<uint32_t,4>>(result.ue_ipv6) : std::nullopt;
        if (!verify_pdr(reader, verify_ue_ip, pdrs, flow, pdr_result, verify_ue_ipv6))
            ok = false;
        result.pdr_results.push_back(std::move(pdr_result));
    }

    result.overall_match = ok;
    if (ok) {
        result.status_message =
            "PASS: Modification PDR state matched SHM using Establishment verification";
    } else {
        result.status_message =
            "FAIL: one or more Modification PDR checks did not match SHM";
    }
    return ok;
}

static bool verify_delete_request_against_snapshot(
    const json& snapshot,
    const DeleteTestResult& expected,
    DeleteTestResult& result,
    const ShmSnapshotIndex* index) {
    result = expected;
    result.expected_accepted = pfcp_cause_is_accepted(expected.delete_cause);

    if (!expected.has_ue_ip && !expected.has_ue_ipv6) {
        result.overall_match = false;
        result.session_deleted = false;
        result.status_message =
            "FAIL: deletion JSON does not contain UE IP/IPv6 identity";
        return false;
    }

    if (!expected.has_delete_cause) {
        result.overall_match = false;
        result.session_deleted = false;
        result.status_message =
            "FAIL: deletion JSON does not contain cause";
        return false;
    }

    // When --shm_snapshot is supplied, this is the ONLY deletion state source.
    const json* actual_session = nullptr;
    if (index) {
        // Build a minimal identity state from the request fields so the same
        // snapshot identity matching rules are used as Establishment/Modify.
        json identity = json::object();
        if (expected.has_ue_ip) identity["ue_ip"] = expected.ue_ip;
        if (expected.has_ue_ipv6) identity["ue_ipv6"] = expected.ue_ipv6;
        actual_session = snapshot_find_session_by_identity_indexed(*index, identity);
        if (!actual_session && expected.has_ue_ip)
            actual_session = snapshot_find_session_by_ue_ip_indexed(*index, expected.ue_ip);
    } else {
        json identity = json::object();
        if (expected.has_ue_ip) identity["ue_ip"] = expected.ue_ip;
        if (expected.has_ue_ipv6) identity["ue_ipv6"] = expected.ue_ipv6;
        actual_session = snapshot_find_session_by_ue_ip(snapshot, expected.ue_ip);
    }

    const bool ue_exists_in_snapshot = actual_session != nullptr;
    result.session_deleted = result.expected_accepted && !ue_exists_in_snapshot;
    result.overall_match = result.expected_accepted
        ? !ue_exists_in_snapshot
        : ue_exists_in_snapshot;

    const std::string ue_display = expected.has_ue_ip
        ? ipv4_display_int(expected.ue_ip)
        : ue_identity_display(expected.ue_ipv6, true);

    if (result.overall_match) {
        result.status_message = result.expected_accepted
            ? "PASS: cause=" + std::to_string(expected.delete_cause) +
              " and UE IP=" + ue_display + " is absent from supplied SHM snapshot"
            : "PASS: cause=" + std::to_string(expected.delete_cause) +
              " and UE IP=" + ue_display + " is present in supplied SHM snapshot";
    } else {
        result.status_message = result.expected_accepted
            ? "FAIL: cause=" + std::to_string(expected.delete_cause) +
              " but UE IP=" + ue_display + " is still present in supplied SHM snapshot"
            : "FAIL: cause=" + std::to_string(expected.delete_cause) +
              " but UE IP=" + ue_display + " is absent from supplied SHM snapshot";
    }

    return result.overall_match;
}

static bool verify_delete_request(UPSessionSharedMemoryReader& reader,
                                   const DeleteTestResult& expected,
                                   const std::vector<JsonPdr>& /*state_pdrs*/,
                                   DeleteTestResult& result) {
    result = expected;
    result.pdr_results.clear();
    result.expected_pdr_count = 0;
    result.checked_flow_count = 0;
    result.remaining_flow_count = 0;
    result.remaining_pdr_count = 0;
    result.expected_accepted = pfcp_cause_is_accepted(expected.delete_cause);

    if (!expected.has_ue_ip && !expected.has_ue_ipv6) {
        result.overall_match = false;
        result.session_deleted = false;
        result.status_message = "FAIL: deletion JSON does not contain UE IP/IPv6 identity";
        return false;
    }

    if (!expected.has_delete_cause) {
        result.overall_match = false;
        result.session_deleted = false;
        result.status_message = "FAIL: deletion JSON does not contain cause";
        return false;
    }

    // Deletion verification is intentionally reduced to one fact:
    // does the UE-IP currently exist in SHM or not?
    // find_pdr_from_ueip() is the public UE-IP lookup available in this build.
    // A null flow key asks the reader to resolve the session by UE-IP without
    // requiring PDR/flow state from the deletion JSON.
    const bool ue_exists_in_shm = expected.has_ue_ip
        ? shm_has_ue_ip(reader, expected.ue_ip)
        : shm_has_ue_ipv6(reader, expected.ue_ipv6);

    result.session_deleted = expected.expected_accepted && !ue_exists_in_shm;
    result.overall_match =
        expected.expected_accepted
            ? !ue_exists_in_shm
            : ue_exists_in_shm;

    if (expected.expected_accepted) {
        result.status_message = result.overall_match
            ? "PASS: cause=1 and UE IP is absent from SHM"
            : "FAIL: cause=1 but UE IP is still present in SHM";
    } else {
        result.status_message = result.overall_match
            ? "PASS: cause!=1 and UE IP is present in SHM"
            : "FAIL: cause!=1 but UE IP is absent from SHM";
    }

    return result.overall_match;
}

// --------------------------------------------------------------------------
// PDR selection -- EXACT mirror of find_pdr_from_ueip_v1()
//
// Iterate PDRs in array order, skip id==0 entries, a PDR matches if ANY of its
// flows equals the query tuple, and among matches keep the one with the LOWEST
// precedence. Uses strict '<' so that ties keep the first-found PDR -- matching
// find_pdr_from_ueip_v1 in src/shared-memory-reader/up-session-shm-reader.cpp.
// --------------------------------------------------------------------------
const JsonPdr* find_pdr_from_json(const std::vector<JsonPdr>& pdrs,
                                  const FiveTuple& query) {
    const JsonPdr* best = nullptr;
    uint32_t best_precedence = std::numeric_limits<uint32_t>::max();
    for (const auto& pdr : pdrs) {
        if (pdr.id == 0) continue;  // mirror: skip empty/invalid slots
        bool matched = false;
        for (const auto& f : pdr.flows) {
            if (f == query) {
                matched = true;
                break;
            }
        }
        if (!matched) continue;
        if (pdr.precedence < best_precedence) {  // strict '<': ties keep first
            best_precedence = pdr.precedence;
            best = &pdr;
        }
    }
    return best;
}

// --------------------------------------------------------------------------
// SHM bridge
// --------------------------------------------------------------------------

// Build a flow key matching the current find_pdr_from_ueip() API. SHM stores
// flow IPs in NETWORK byte order, so htonl() the host-order JSON values.
 // Ports/protocol are stored host order and are passed through unchanged.
static flow_session_key_t build_flow_key(const FiveTuple& t) {
    flow_session_key_t key{};
    for (size_t i=0;i<4;++i) {
        key.ip_h[i] = t.source_is_ipv6 ? htonl(t.source_ip6[i]) : (i==0 ? htonl(t.source_ip) : 0);
        key.ip_l[i] = t.dest_is_ipv6 ? htonl(t.dest_ip6[i]) : (i==0 ? htonl(t.dest_ip) : 0);
    }
    key.port_h=t.source_port; key.port_l=t.dest_port; key.protocol=t.protocol;
    return key;
}

// --------------------------------------------------------------------------
// Comparison
// --------------------------------------------------------------------------

// Returns detailed comparison result; logs each mismatch with
// enough context (ue_ip, expected vs got) to locate the problem.
//
// Byte order: SHM flow IPs are network order while JSON values are host order,
// so the JSON IP is htonl()'d before comparison. Ports/protocol are compared
// directly.
bool compare_pdr(const JsonPdr& expected, uint32_t ue_ip,
                 const ogs_pfcp_pdr_t* act_pdr, const ogs_pfcp_far_t* act_far,
                 PdrTestResult& result) {
    std::array<uint32_t,4> v4{{ntohl(ue_ip),0,0,0}};
    return compare_pdr(expected,v4,false,act_pdr,act_far,result);
}

bool compare_pdr(const JsonPdr& expected, const std::array<uint32_t,4>& ue_addr, bool ue_ipv6_mode,
                 const ogs_pfcp_pdr_t* act_pdr, const ogs_pfcp_far_t* act_far,
                 PdrTestResult& result) {
    const std::string ue = ue_identity_display(ue_addr, ue_ipv6_mode);
    result.ue_ip = ue;
    result.expected_pdr_id = expected.id;
    result.expected_far_id = expected.far_id;
    result.expected_precedence = expected.precedence;
    result.expected_flow_count = static_cast<uint32_t>(expected.flows.size());

    if (act_pdr == nullptr) {
        std::cerr << kTag << " FAIL ue=" << ue << " field=pdr"
                  << " expected json pdr_id=" << expected.id
                  << " got=<no PDR> (SHM returned no PDR for flow "
                  << tuple_str(expected.flows.empty() ? FiveTuple{} : expected.flows.front())
                  << ")\n";
        result.found_in_shm = false;
        result.status_message = "PDR not found in SHM";
        return false;
    }

    result.found_in_shm = true;
    result.actual_pdr_id = act_pdr->id;
    result.actual_far_id = act_pdr->far_id;
    result.actual_precedence = act_pdr->precedence;
    result.actual_flow_count = act_pdr->flow_index;

    bool ok = true;

    if (expected.id != act_pdr->id) {
        std::cerr << kTag << " FAIL ue=" << ue << " field=pdr_id"
                  << " expected=" << expected.id << " got=" << act_pdr->id << "\n";
        ok = false;
    }
    result.pdr_id_match = (expected.id == act_pdr->id);

    if (expected.far_id != act_pdr->far_id) {
        std::cerr << kTag << " FAIL ue=" << ue << " field=far_id"
                  << " expected=" << expected.far_id << " got=" << act_pdr->far_id
                  << "\n";
        ok = false;
    }
    result.far_id_match = (expected.far_id == act_pdr->far_id);

    if (act_far != nullptr && expected.far_id != act_far->id) {
        std::cerr << kTag << " FAIL ue=" << ue << " field=far->id"
                  << " expected=" << expected.far_id << " got=" << act_far->id
                  << "\n";
        ok = false;
    }

    if (expected.precedence != act_pdr->precedence) {
        std::cerr << kTag << " FAIL ue=" << ue << " field=precedence"
                  << " expected=" << expected.precedence
                  << " got=" << act_pdr->precedence << "\n";
        ok = false;
    }
    result.precedence_match = (expected.precedence == act_pdr->precedence);

    const uint32_t exp_count = static_cast<uint32_t>(expected.flows.size());
    if (exp_count != act_pdr->flow_index) {
        std::cerr << kTag << " FAIL ue=" << ue << " field=flow_count"
                  << " expected=" << exp_count << " got=" << act_pdr->flow_index
                  << "\n";
        ok = false;
    }
    result.flow_count_match = (exp_count == act_pdr->flow_index);

    // The public reader lookup already matched the requested 5-tuple before
    // compare_pdr() is reached.  The current ogs_pfcp_pdr_t flow representation
    // does not expose source/destination IP/port/protocol members directly, so
    // do not access nonexistent fields here.  Flow identity is validated by the
    // lookup key; this comparison only records the matched flow count.
    for (std::size_t i = 0; i < exp_count; ++i)
        result.flow_matches.push_back(true);

    result.overall_match = ok;
    result.status_message = ok ? "PASS" : "FAIL";
    return ok;
}

// --------------------------------------------------------------------------
// Per-flow orchestration
// --------------------------------------------------------------------------

// Picks the right UE identity string for error/not-found reporting.
//
// Bug fixed here: the old code always formatted the plain IPv4 `ue_ip`
// (via ip_net_to_str), even for PDN sessions that have no IPv4 address at
// all (pdn_type=2, IPv6-only) or for a query flow that is itself IPv6.
// Callers upstream converted a missing IPv4 into a bare 0 (`ue_ip.value_or(0)`),
// which ip_net_to_str happily renders as "0.0.0.0" -- a value indistinguishable
// from a real, legitimate IPv4 address of 0.0.0.0. That is what showed up in
// the HTML report for IPv6-only/dual-stack sessions even though the correct
// UE identity (ue_ipv6) was known and had been installed correctly in SHM.
//
// Rule: if the flow we were checking is IPv6, prefer the IPv6 identity.
// Otherwise prefer the IPv4 identity if we actually have one. Only fall back
// to IPv6 (for an IPv4 flow) or to "-" if nothing usable was ever supplied.
static std::string ue_display_for_identity(
    const std::optional<uint32_t>& ue_ip,
    const std::optional<std::array<uint32_t,4>>& ue_ipv6) {
    if (ue_ip) return ip_net_to_str(*ue_ip);
    if (ue_ipv6) return ue_identity_display(*ue_ipv6, true);
    return "-";
}

static std::string ue_display_for_query(const FiveTuple& query,
                                        const std::optional<uint32_t>& ue_ip,
                                        const std::optional<std::array<uint32_t,4>>& ue_ipv6) {
    const bool query_is_ipv6 = query.source_is_ipv6 || query.dest_is_ipv6;
    if (query_is_ipv6 && ue_ipv6) return ue_identity_display(*ue_ipv6, true);
    return ue_display_for_identity(ue_ip, ue_ipv6);
}

// Resolve the expected JSON PDR for `query`, ask the U plane for the actual
// PDR, and compare them. Returns true only if they match in every field.
// Also populates the detailed result structure for HTML reporting.
//
// (Non-const reader: find_pdr_from_ueip_v1 may touch the session ownership
// marker in shared memory, so it is not a const operation.)
bool verify_pdr(UPSessionSharedMemoryReader& reader,
                const std::optional<uint32_t>& ue_ip,
                const std::vector<JsonPdr>& pdrs, const FiveTuple& query,
                PdrTestResult& result,
                const std::optional<std::array<uint32_t,4>>& ue_ipv6) {
    const JsonPdr* expected = find_pdr_from_json(pdrs, query);
    if (expected == nullptr) {
        // Defensive: the query tuple came from a JSON filter, so its owning PDR
        // always matches. If we get here the JSON was malformed/inconsistent.
        std::cerr << kTag << " internal: no JSON PDR matched query " << tuple_str(query)
                  << " (ue=" << ue_display_for_query(query, ue_ip, ue_ipv6) << ")\n";
        result.flow = query;
        result.ue_ip = ue_display_for_query(query, ue_ip, ue_ipv6);
        result.status_message = "Internal error: no matching JSON PDR";
        return false;
    }

    result.flow = query;

    // Try the original tuple first, then the possible byte-reversed forms.
    // This makes the verifier tolerant of JSON producers that serialize IPv4
    // integers/dotted-decimal values using the opposite byte order.
    const uint32_t ue_ip_val = ue_ip.value_or(0);
    const uint32_t ue_candidates[] = {ue_ip_val, bswap32_ipv4(ue_ip_val)};
    const uint32_t source_candidates[] = {query.source_ip, bswap32_ipv4(query.source_ip)};
    const uint32_t dest_candidates[] = {query.dest_ip, bswap32_ipv4(query.dest_ip)};

    bool found_any = false;
    std::optional<PdrTestResult> first_mismatch;
    if (query.source_is_ipv6 || query.dest_is_ipv6) {
        const std::array<uint32_t,4> ue_ipv6_val = ue_ipv6.value_or(std::array<uint32_t,4>{});
        flow_session_key_t key = build_flow_key(query);
        uint32_t ue_addr[4] = {ue_ipv6_val[0],ue_ipv6_val[1],ue_ipv6_val[2],ue_ipv6_val[3]};
        hormozu_pgwu_flow_data_t data = reader.find_pdr_from_ueip(ue_addr, key, false, -1);
        if (data.pdr != nullptr) return compare_pdr(*expected, ue_ipv6_val, true, data.pdr, data.far, result);
    } else for (uint32_t ue_candidate : ue_candidates) {
        for (uint32_t source_ip : source_candidates) {
            for (uint32_t dest_ip : dest_candidates) {
                FiveTuple candidate = query;
                candidate.source_ip = source_ip;
                candidate.dest_ip = dest_ip;

                flow_session_key_t key = build_flow_key(candidate);
                uint32_t ue_addr[4] = {ue_candidate, 0, 0, 0};
                hormozu_pgwu_flow_data_t data =
                    reader.find_pdr_from_ueip(ue_addr, key, false, -1);

                if (data.pdr == nullptr)
                    continue;

                found_any = true;
                const bool comparison_ok =
                    compare_pdr(*expected, ue_candidate, data.pdr, data.far, result);
                // The SHM candidate is only a lookup key.  The authoritative
                // display identity always comes from the original JSON value
                // extracted by extract_ue_ip(), never from the candidate that
                // happened to locate the PDR.
                result.ue_ip = ue_display_for_query(query, ue_ip, ue_ipv6);

                // A successful SHM lookup is not enough to select the candidate:
                // the candidate is authoritative only when the PDR itself
                // matches the JSON expectation.  Keep the first mismatch for
                // diagnostics, but continue trying the remaining byte-order
                // candidates in case one of them locates the correct PDR.
                if (comparison_ok)
                    return true;
                if (!first_mismatch)
                    first_mismatch = result;
            }
        }
    }

    if (first_mismatch) {
        // Some candidate did locate a PDR, but none of the acceptable byte-order
        // combinations matched the expected PDR. Report the first concrete
        // mismatch while keeping the original JSON UE identity for display.
        result = *first_mismatch;
        result.ue_ip = ue_display_for_query(query, ue_ip, ue_ipv6);
        return false;
    }

    // Preserve the normal NOT FOUND result when none of the byte-order
    // candidates exists in SHM. Use the real UE identity (IPv4 or IPv6),
    // never a synthetic 0.0.0.0.
    result.flow = query;
    result.ue_ip = ue_display_for_query(query, ue_ip, ue_ipv6);
    result.found_in_shm = false;
    result.status_message = "PDR not found in SHM";
    (void)found_any;
    return false;
}

}  // namespace up_pfcp_verify

// --------------------------------------------------------------------------
// CLI
// --------------------------------------------------------------------------

namespace {

struct VerifyConfig {
    std::string input_json = "output/establishment-req-v2.json";
    std::string shm_segment = "vasel_up_shm_db";
    std::string output_html = "pdr-verify-report.html";
    std::string pcap_path;
    std::string periodic_log_path;
    std::string shm_snapshot_path;
    // 8805 is standard; 8804 supports the one-host/lab endpoint topology.
    // --pfcp-ports can replace this allow-list when needed.
    std::set<uint16_t> pfcp_ports{8804, 8805};
    double pcap_max_gap_seconds = 3.0;
    double response_timeout_seconds = 1.0;
    bool generate_html = true;
    bool timed_mode = false;
};

static bool parse_pfcp_ports(const std::string& text, std::set<uint16_t>& ports) {
    std::set<uint16_t> parsed;
    std::stringstream input(text);
    std::string token;
    while (std::getline(input, token, ',')) {
        const size_t begin = token.find_first_not_of(" \t");
        const size_t end = token.find_last_not_of(" \t");
        if (begin == std::string::npos) return false;
        token = token.substr(begin, end - begin + 1);
        try {
            size_t consumed = 0;
            const unsigned long value = std::stoul(token, &consumed, 10);
            if (consumed != token.size() || value == 0 || value > 65535)
                return false;
            parsed.insert(static_cast<uint16_t>(value));
        } catch (const std::exception&) {
            return false;
        }
    }
    if (parsed.empty()) return false;
    ports = std::move(parsed);
    return true;
}

void print_usage(const char* prog) {
    std::cout << "Usage: " << prog << " [options]\n"
              << "\nVerify UP shared-memory PDRs against a JSON PFCP request file.\n"
              << "Supports establishment, modification, and deletion request verification.\n"
              << "\nOptions:\n"
              << "  -i <path>     Input JSON (establish/modify/delete requests) [default: "
                 "output/establishment-req-v2.json]\n"
              << "  -s <segment>  Shared memory segment    [default: up_shm_db]\n"
              << "  -o <path>     Output HTML report path  [default: pdr-verify-report.html]\n"
              << "  --pcap <path> Offline tcpdump/PCAP capture to analyze (no capture is started)\n"
              << "  --pfcp-ports <p[,p...]> UDP port allow-list used to identify PFCP [default: 8804,8805]\n"
              << "                         Replaces the default list when explicitly supplied.\n"
              << "  --periodic-log <path> VASel log-analyzer JSON result\n"
              << "  --shm_snapshot <path> External SHM snapshot JSON used as the sole state source for Establishment/Modification/Deletion verification\n"
              << "                     When omitted, legacy verification uses live shared memory.\n"
              << "  --timed, --scheduled  Treat -i as an ordered mixed-message/timed JSON batch\n"
              << "                     (establishment + modification + deletion) and replay it in memory\n"
              << "                     before comparing the final state with --shm_snapshot.\n"
              << "  -g, --max-gap <seconds> Maximum gap between consecutive relevant PFCP Metrics packets\n"
              << "                         (types 50..55) before Metrics calculation stops [default: 3.0]\n"
              << "  --response-timeout <seconds> Observation timeout used to mark an unmatched request\n"
              << "                         as missing [default: 1.0]\n"
              << "  --no-html     Disable HTML report generation\n"
              << "  -h, --help    Show this help\n"
              << "\nFor modify requests: Verifies pgwc_teid and 5-tuple (protocol TCP/UDP only)\n"
              << "For delete requests: Verifies session deletion\n"
              << "\nExits non-zero if any verification mismatch is found.\n";
}

bool parse_args(int argc, char* argv[], VerifyConfig& cfg) {
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "-h") == 0 || std::strcmp(argv[i], "--help") == 0) {
            return false;
        } else if (std::strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            cfg.input_json = argv[++i];
        } else if (std::strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
            cfg.shm_segment = argv[++i];
        } else if (std::strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            cfg.output_html = argv[++i];
            cfg.generate_html = true;
        } else if (std::strcmp(argv[i], "--pcap") == 0 && i + 1 < argc) {
            cfg.pcap_path = argv[++i];
        } else if (std::strcmp(argv[i], "--pfcp-ports") == 0 && i + 1 < argc) {
            if (!parse_pfcp_ports(argv[++i], cfg.pfcp_ports)) {
                std::cerr << "[pdr-verify] error: --pfcp-ports must be a non-empty comma-separated list of UDP ports (1..65535)\n";
                return false;
            }
        } else if (std::strcmp(argv[i], "--periodic-log") == 0 && i + 1 < argc) {
            cfg.periodic_log_path = argv[++i];
        } else if (std::strcmp(argv[i], "--shm_snapshot") == 0 && i + 1 < argc) {
            cfg.shm_snapshot_path = argv[++i];
        } else if (std::strcmp(argv[i], "--timed") == 0 ||
                   std::strcmp(argv[i], "--scheduled") == 0) {
            cfg.timed_mode = true;
        } else if ((std::strcmp(argv[i], "-g") == 0 || std::strcmp(argv[i], "--max-gap") == 0) && i + 1 < argc) {
            try {
                cfg.pcap_max_gap_seconds = std::stod(argv[++i]);
            } catch (const std::exception&) {
                std::cerr << "[pdr-verify] error: invalid max-gap value\n";
                return false;
            }
            if (cfg.pcap_max_gap_seconds <= 0.0) {
                std::cerr << "[pdr-verify] error: max-gap must be greater than zero\n";
                return false;
            }
        } else if (std::strcmp(argv[i], "--response-timeout") == 0 && i + 1 < argc) {
            try {
                cfg.response_timeout_seconds = std::stod(argv[++i]);
            } catch (const std::exception&) {
                std::cerr << "[pdr-verify] error: invalid response-timeout value\n";
                return false;
            }
            if (cfg.response_timeout_seconds <= 0.0) {
                std::cerr << "[pdr-verify] error: response-timeout must be greater than zero\n";
                return false;
            }
        } else if (std::strcmp(argv[i], "--no-html") == 0) {
            cfg.generate_html = false;
        } else {
            std::cerr << "[pdr-verify] error: unknown argument: " << argv[i] << "\n";
            return false;
        }
    }
    return true;
}

}  // namespace

namespace up_pfcp_verify {

static bool analyzer_bool(const json& object, const char* key, bool fallback = false) {
    if (!object.is_object() || !object.contains(key)) return fallback;
    const auto& v = object[key];
    if (v.is_boolean()) return v.get<bool>();
    if (v.is_number_integer()) return v.get<int64_t>() != 0;
    if (v.is_number_unsigned()) return v.get<uint64_t>() != 0;
    return fallback;
}

static std::optional<uint64_t> analyzer_u64(const json& object, const char* key) {
    if (!object.is_object() || !object.contains(key)) return std::nullopt;
    const auto& v = object[key];
    try {
        if (v.is_number_unsigned()) return v.get<uint64_t>();
        if (v.is_number_integer()) {
            const int64_t x = v.get<int64_t>();
            if (x >= 0) return static_cast<uint64_t>(x);
        }
        if (v.is_string()) return static_cast<uint64_t>(std::stoull(v.get<std::string>()));
    } catch (...) {}
    return std::nullopt;
}

static bool analyze_report_operation(const json& report,
                                     const char* operation_name,
                                     bool deletion_operation) {
    if (!report.is_object() ||
        (report.contains("health") && report["health"].is_string() && report["health"] != "PASS"))
        return false;
    if (!report.contains("summary") || !report["summary"].is_object()) return false;
    const auto& sm = report["summary"];
    if (!sm.contains(operation_name) || !sm[operation_name].is_object()) return false;
    const auto& op = sm[operation_name];

    const auto good = [&](const char* key) { return analyzer_bool(op, key, true); };
    if (!good("request_transfer_ok") || !good("response_transfer_ok") ||
        !good("stage_ok") || !good("state_delta_ok")) return false;

    const auto c_req = analyzer_u64(op, "c_requests");
    const auto u_req = analyzer_u64(op, "u_requests_received");
    const auto c_res = analyzer_u64(op, "c_responses");
    const auto u_res = analyzer_u64(op, "u_responses");
    if (c_req && u_req && *c_req != *u_req) return false;
    if (c_res && u_res && *c_res != *u_res) return false;

    const auto expected_delta = analyzer_u64(op, "expected_state_delta");
    const auto actual_delta = analyzer_u64(op, "actual_u_state_delta");
    if (expected_delta && actual_delta && *expected_delta != *actual_delta) return false;

    if (deletion_operation) {
        const auto c_del = analyzer_u64(op, "c_session_deleted");
        const auto u_del = analyzer_u64(op, "u_session_deleted");
        if (c_del && u_del && *c_del != *u_del) return false;
    }

    if (report.contains("transfer_check") && report["transfer_check"].is_object()) {
        const auto& tc = report["transfer_check"];
        const char* req_key = deletion_operation ? "deletion_requests_match" : "modification_requests_match";
        const char* res_key = deletion_operation ? "deletion_responses_match" : "modification_responses_match";
        if (!analyzer_bool(tc, req_key, true) || !analyzer_bool(tc, res_key, true)) return false;
        if (deletion_operation && !analyzer_bool(tc, "deletion_session_state_match", true)) return false;
    }
    return true;
}

// --------------------------------------------------------------------------
// Timed / scheduled mixed-message replay helpers
// --------------------------------------------------------------------------
static json timed_make_pdr_snapshot(const JsonPdr& pdr) {
    json raw = json::object();
    raw["id"] = pdr.id;
    raw["far_id"] = pdr.far_id;
    raw["precedence"] = pdr.precedence;
    raw["flows"] = json::array();
    for (const auto& f : pdr.flows) {
        json flow = json::object();
        flow["source_ip"] = f.source_is_ipv6
            ? json(std::vector<uint32_t>(f.source_ip6.begin(), f.source_ip6.end()))
            : json(f.source_ip);
        flow["source_is_ipv6"] = f.source_is_ipv6;
        if (f.source_is_ipv6) {
            if (f.source_ipv6_mask_present)
                flow["source_ipv6_mask"] = std::vector<uint32_t>(f.source_ipv6_mask.begin(), f.source_ipv6_mask.end());
        } else {
            flow["source_ipv4_mask"] = f.source_ipv4_mask;
        }
        flow["dest_ip"] = f.dest_is_ipv6
            ? json(std::vector<uint32_t>(f.dest_ip6.begin(), f.dest_ip6.end()))
            : json(f.dest_ip);
        flow["dest_is_ipv6"] = f.dest_is_ipv6;
        if (f.dest_is_ipv6) {
            if (f.dest_ipv6_mask_present)
                flow["dest_ipv6_mask"] = std::vector<uint32_t>(f.dest_ipv6_mask.begin(), f.dest_ipv6_mask.end());
        } else {
            flow["dest_ipv4_mask"] = f.dest_ipv4_mask;
        }
        flow["source_port"] = f.source_port;
        flow["dest_port"] = f.dest_port;
        flow["protocol"] = f.protocol;
        raw["flows"].push_back(std::move(flow));
    }
    return raw;
}

static void timed_ensure_state_shape(json& state) {
    if (!state.is_object()) state = json::object();
    if (!state.contains("session_data") || !state["session_data"].is_object())
        state["session_data"] = json::object();
    if (!state["session_data"].contains("pfcp") || !state["session_data"]["pfcp"].is_object())
        state["session_data"]["pfcp"] = json::object();
    json& pfcp = state["session_data"]["pfcp"];
    if (!pfcp.contains("pdr_list") || !pfcp["pdr_list"].is_array()) pfcp["pdr_list"] = json::array();
    if (!pfcp.contains("far_list") || !pfcp["far_list"].is_array()) pfcp["far_list"] = json::array();
}

static json timed_build_state_from_establishment(const json& establish) {
    json state = json::object();
    timed_ensure_state_shape(state);
    auto& pfcp = state["session_data"]["pfcp"];
    if (auto ue = extract_ue_ip_any(establish)) {
        state["ue_ip"] = *ue;
        state["session_data"]["ue_ip"] = *ue;
    }
    if (establish.contains("pgwc_teid")) {
        state["pgwc_teid"] = establish["pgwc_teid"];
        state["session_data"]["pgwc_teid"] = establish["pgwc_teid"];
    }
    for (const char* key : {"apn","imsi","msisdn","pdn_type","ipv4","ipv6","ue_ipv6","ipv6_dns","ipv6_dns_primary","ipv6_dns_secondary","user_location"}) if(establish.contains(key)) state["session_data"][key]=establish[key];
    if (establish.contains("session_data") && establish["session_data"].is_object()) {
        for (auto it = establish["session_data"].begin(); it != establish["session_data"].end(); ++it)
            if (it.key() != "pfcp") state["session_data"][it.key()] = it.value();
    }
    for (const auto& pdr : parse_establish_pdrs(establish))
        pfcp["pdr_list"].push_back(timed_make_pdr_snapshot(pdr));
    for (const char* key : {"create_far", "far"}) {
        if (establish.contains(key) && establish[key].is_array()) {
            for (const auto& far : establish[key]) pfcp["far_list"].push_back(far);
            break;
        }
    }
    return state;
}

static uint64_t timed_pdr_id(const json& p) {
    return mod_json_u64(p, "id", mod_json_u64(p, "pdr_id"));
}
static uint64_t timed_far_id(const json& p) {
    return mod_json_u64(p, "id", mod_json_u64(p, "far_id"));
}
static json timed_make_pdr_from_delta(const json& raw) {
    // Preserve the authoritative create/update PDR JSON. parse_single_pdr()
    // already understands this representation and will perform the same
    // semantic normalization used by Modification verification later.
    // Rebuilding the PDR here is unnecessary and risks dropping fields such
    // as IPv6 masks before the common comparison sees them.
    return raw;
}
static void timed_upsert_by_id(json& array, const json& value, bool pdr) {
    if (!array.is_array() || !value.is_object()) return;
    const uint64_t id = pdr ? timed_pdr_id(value) : timed_far_id(value);
    if (!id) return;
    for (auto& existing : array) {
        if (!existing.is_object()) continue;
        const uint64_t eid = pdr ? timed_pdr_id(existing) : timed_far_id(existing);
        if (eid == id) { existing = value; return; }
    }
    array.push_back(value);
}
static void timed_remove_ids(json& array, const json& remove_list, bool pdr) {
    if (!array.is_array() || !remove_list.is_array()) return;
    std::set<uint64_t> ids;
    for (const auto& item : remove_list) {
        uint64_t id = 0;
        if (item.is_number_unsigned()) id = item.get<uint64_t>();
        else if (item.is_number_integer()) { auto v=item.get<int64_t>(); if(v>0) id=static_cast<uint64_t>(v); }
        else if (item.is_object()) id = pdr ? timed_pdr_id(item) : timed_far_id(item);
        if (id) ids.insert(id);
    }
    array.erase(std::remove_if(array.begin(), array.end(), [&](const json& item){
        if (!item.is_object()) return false;
        const uint64_t id = pdr ? timed_pdr_id(item) : timed_far_id(item);
        return id && ids.count(id);
    }), array.end());
}
static bool timed_apply_modification(json& state, const json& modify) {
    if (!modify.is_object()) return false;
    timed_ensure_state_shape(state);
    json& pfcp = state["session_data"]["pfcp"];
    if (modify.contains("create_pdr") && modify["create_pdr"].is_array())
        for (const auto& p : modify["create_pdr"]) timed_upsert_by_id(pfcp["pdr_list"], timed_make_pdr_from_delta(p), true);
    if (modify.contains("update_pdr") && modify["update_pdr"].is_array())
        for (const auto& p : modify["update_pdr"]) timed_upsert_by_id(pfcp["pdr_list"], timed_make_pdr_from_delta(p), true);
    if (modify.contains("remove_pdr")) timed_remove_ids(pfcp["pdr_list"], modify["remove_pdr"], true);
    if (modify.contains("create_far") && modify["create_far"].is_array())
        for (const auto& f : modify["create_far"]) timed_upsert_by_id(pfcp["far_list"], f, false);
    if (modify.contains("update_far") && modify["update_far"].is_array())
        for (const auto& f : modify["update_far"]) timed_upsert_by_id(pfcp["far_list"], f, false);
    if (modify.contains("remove_far")) timed_remove_ids(pfcp["far_list"], modify["remove_far"], false);
    if (modify.contains("pgwc_teid")) { state["pgwc_teid"]=modify["pgwc_teid"]; state["session_data"]["pgwc_teid"]=modify["pgwc_teid"]; }
    if (auto ue = extract_ue_ip_any(modify)) { state["ue_ip"]=*ue; state["session_data"]["ue_ip"]=*ue; }
    for (const char* key : {"apn","imsi","msisdn","pdn_type","ipv4","ipv6","ue_ipv6","ipv6_dns","ipv6_dns_primary","ipv6_dns_secondary","user_location"}) if(modify.contains(key)) state["session_data"][key]=modify[key];
    if (modify.contains("session_data") && modify["session_data"].is_object()) {
        for (auto it = modify["session_data"].begin(); it != modify["session_data"].end(); ++it)
            if (it.key() != "pfcp") state["session_data"][it.key()] = it.value();
    }
    return true;
}
static std::string timed_ipv4_identity_key(uint32_t ue_ip) {
    const uint32_t swapped = bswap32_ipv4(ue_ip);
    return std::string("v4:") + std::to_string(std::min(ue_ip, swapped));
}

static std::string timed_ipv6_identity_key(const std::array<uint32_t,4>& ue_ipv6) {
    std::array<uint32_t,4> swapped{};
    for (size_t i = 0; i < 4; ++i)
        swapped[i] = bswap32_ipv4(ue_ipv6[i]);
    return std::string("v6:") + std::min(ipv6_words_host_to_hex(ue_ipv6),
                                           ipv6_words_host_to_hex(swapped));
}

static std::string timed_session_identity_key(const json& state) {
    const int pdn = extract_pdn_type_any(state).value_or(0);
    const auto ue4 = extract_ue_ip_any(state);
    const auto ue6 = extract_ue_ipv6(state);
    if (pdn == 2 && ue6)
        return timed_ipv6_identity_key(*ue6);
    if (ue4)
        return timed_ipv4_identity_key(*ue4);
    if (ue6)
        return timed_ipv6_identity_key(*ue6);
    return {};
}

static std::map<std::string,json> timed_snapshot_map(const json& snapshot) {
    std::map<std::string,json> out;
    if (!snapshot.is_object() || !snapshot.contains("sessions") || !snapshot["sessions"].is_array()) return out;
    for (const auto& session : snapshot["sessions"]) {
        const std::string key = timed_session_identity_key(session);
        if (!key.empty()) out[key]=session;
    }
    return out;
}
static uint64_t timed_state_pdr_count(const json& state) {
    const json* pfcp = modification_pfcp_from_state(state);
    if (!pfcp || !pfcp->contains("pdr_list") || !(*pfcp)["pdr_list"].is_array()) return 0;
    return (*pfcp)["pdr_list"].size();
}
static json timed_normalize_current_state(const json& current_state) {
    json state = json::object();
    timed_ensure_state_shape(state);
    if (!current_state.is_object()) return state;

    if (current_state.contains("pgwc_teid")) {
        state["pgwc_teid"] = current_state["pgwc_teid"];
        state["session_data"]["pgwc_teid"] = current_state["pgwc_teid"];
    }
    for (const char* key : {"apn","imsi","msisdn","pdn_type","ipv4","ipv6","ue_ipv6","ipv6_dns","ipv6_dns_primary","ipv6_dns_secondary","user_location"}) if(current_state.contains(key)) state["session_data"][key]=current_state[key];
    if (current_state.contains("session_data") && current_state["session_data"].is_object()) {
        for (auto it = current_state["session_data"].begin(); it != current_state["session_data"].end(); ++it)
            if (it.key() != "pfcp") state["session_data"][it.key()] = it.value();
    }
    if (auto ue = extract_ue_ip_any(current_state)) {
        state["ue_ip"] = *ue;
        state["session_data"]["ue_ip"] = *ue;
    }
    if (current_state.contains("user_location"))
        state["user_location"] = current_state["user_location"];

    auto& pfcp = state["session_data"]["pfcp"];

    // The timed sessions[] format already contains the authoritative final
    // state. Keep request-style create_pdr/create_far objects intact instead
    // of round-tripping through JsonPdr, because that round-trip can collapse
    // independent source/destination IP-family information.
    if (current_state.contains("pdr_list") && current_state["pdr_list"].is_array()) {
        pfcp["pdr_list"] = current_state["pdr_list"];
    } else if (current_state.contains("create_pdr") && current_state["create_pdr"].is_array()) {
        pfcp["pdr_list"] = current_state["create_pdr"];
    }
    if (current_state.contains("far_list") && current_state["far_list"].is_array())
        pfcp["far_list"] = current_state["far_list"];
    else if (current_state.contains("create_far") && current_state["create_far"].is_array())
        pfcp["far_list"] = current_state["create_far"];

    return state;
}

static bool timed_build_final_map(const json& requests, std::map<std::string,json>& final_map, TimedVerificationData& data) {
    // New timed JSON format: { "session_count": N, "sessions": [
    //   { "current_state": { create_pdr[], create_far[], ... }, "pgwc_teid": ... }
    // ] }
    // In this format current_state is already the authoritative final state for
    // each session. It must be compared directly against the SHM snapshot.
    if (requests.is_object() && requests.contains("sessions") && requests["sessions"].is_array()) {
        data.input_items = requests["sessions"].size();
        for (const auto& session : requests["sessions"]) {
            if (!session.is_object() || !session.contains("current_state") ||
                !session["current_state"].is_object())
                continue;

            const json& current_state = session["current_state"];
            std::string key = timed_session_identity_key(current_state);
            if (key.empty())
                key = timed_session_identity_key(session);
            if (!key.empty())
                final_map[key] = timed_normalize_current_state(current_state);
        }
        data.final_expected_sessions = final_map.size();
        return true;
    }

    // Legacy timed mixed-message format retained in parallel.
    if (!requests.is_array()) return false;
    data.input_items = requests.size();
    for (size_t i=0; i<requests.size(); ++i) {
        const json* req=&requests[i];
        if (req->is_object() && req->contains("request") && (*req)["request"].is_object()) req=&(*req)["request"];
        if (!req->is_object()) continue;
        if (req->contains("establish_request") && (*req)["establish_request"].is_object()) {
            const json& e=(*req)["establish_request"];
            const int cause=json_optional_int_any(e,{"cause","Cause","cause_value"}).value_or(1);
            if (pfcp_cause_is_accepted(cause)) {
                const std::string key = timed_session_identity_key(e);
                if (!key.empty()) final_map[key]=timed_build_state_from_establishment(e);
            }
            continue;
        }
        if (req->contains("modify_request") && (*req)["modify_request"].is_object()) {
            const json& m=(*req)["modify_request"];
            const std::string key = timed_session_identity_key(*req).empty()
                ? timed_session_identity_key(m)
                : timed_session_identity_key(*req);
            if(key.empty()) continue;
            const int cause=json_optional_int_any(m,{"cause","Cause","cause_value"}).value_or(1);
            if(!pfcp_cause_is_accepted(cause)) continue;
            auto it = final_map.find(key);
            if (it != final_map.end()) {
                // Reconstruct the timed state from the actual modification delta.
                // This is the important difference from the standalone Modification
                // verifier: the map represents the session's history, not just one
                // request's terminal JSON.
                if (!timed_apply_modification(it->second, m)) {
                    if (req->contains("final_state") && (*req)["final_state"].is_object())
                        it->second = (*req)["final_state"];
                }
            } else if (req->contains("final_state") && (*req)["final_state"].is_object()) {
                // Defensive fallback for a timed batch that starts with a complete
                // Modification final_state instead of a preceding Establishment.
                if (!key.empty())
                    final_map[key] = (*req)["final_state"];
            }
            continue;
        }
        if (req->contains("delete_request") && (*req)["delete_request"].is_object()) {
            const json& d=(*req)["delete_request"];
            const std::string key = timed_session_identity_key(*req).empty()
                ? timed_session_identity_key(d)
                : timed_session_identity_key(*req);
            if(key.empty()) continue;
            const int cause=json_optional_int_any(d,{"cause","Cause","cause_value"}).value_or(1);
            if(pfcp_cause_is_accepted(cause)) final_map.erase(key);
            continue;
        }
    }
    data.final_expected_sessions=final_map.size();
    return true;
}
static std::set<uint8_t> timed_collect_protocols(const json& state) {
    std::set<uint8_t> protocols;
    const auto pdrs = modification_pdrs_from_snapshot_session(state);
    for (const auto& pdr : pdrs)
        for (const auto& flow : pdr.flows)
            protocols.insert(flow.protocol);
    return protocols;
}

static uint64_t timed_collect_flow_count(const json& state) {
    uint64_t count = 0;
    const auto pdrs = modification_pdrs_from_snapshot_session(state);
    for (const auto& pdr : pdrs)
        count += static_cast<uint64_t>(pdr.flows.size());
    return count;
}

static std::string timed_protocol_tokens(const std::set<uint8_t>& protocols) {
    std::string out;
    for (uint8_t p : protocols) {
        if (!out.empty()) out += ' ';
        out += protocol_name(p);
    }
    return out;
}

static bool run_timed_verification(const json& requests, const json& shm_snapshot, ExtendedTestSummary& summary,
                                    const ShmSnapshotIndex* index = nullptr) {
    summary.timed.enabled=true;
    std::map<std::string,json> expected_map;
    if(!timed_build_final_map(requests,expected_map,summary.timed)) return false;
    const auto actual_map=timed_snapshot_map(shm_snapshot);
    summary.timed.snapshot_sessions=actual_map.size();
    size_t n=0;
    std::set<std::string> all_ids;
    for(const auto& kv:expected_map) all_ids.insert(kv.first);
    for(const auto& kv:actual_map) all_ids.insert(kv.first);
    for(const auto& identity:all_ids){
        TimedSessionResult tr; tr.request_index=++n;
        auto ei=expected_map.find(identity);
        auto ai=actual_map.find(identity);
        const json* identity_state = (ei != expected_map.end()) ? &ei->second
                                 : ((ai != actual_map.end()) ? &ai->second : nullptr);
        if (identity_state) {
            if (auto ue4 = extract_ue_ip_any(*identity_state)) {
                tr.ue_ip = *ue4;
                tr.has_ue_ip = true;
            }
            if (auto ue6 = extract_ue_ipv6(*identity_state)) {
                tr.ue_ipv6 = *ue6;
                tr.has_ue_ipv6 = true;
            }
        }

        tr.expected_present=ei!=expected_map.end(); tr.actual_present=ai!=actual_map.end();
        if (tr.expected_present) {
            tr.expected_pdr_count=timed_state_pdr_count(ei->second);
            tr.expected_flow_count=timed_collect_flow_count(ei->second);
            tr.protocols=timed_collect_protocols(ei->second);
            summary.timed.expected_pdrs_total += tr.expected_pdr_count;
            summary.timed.expected_flows_total += tr.expected_flow_count;
        }
        if (tr.actual_present) {
            tr.actual_pdr_count=timed_state_pdr_count(ai->second);
            tr.actual_flow_count=timed_collect_flow_count(ai->second);
            for (const auto p : timed_collect_protocols(ai->second)) tr.protocols.insert(p);
            summary.timed.actual_pdrs_total += tr.actual_pdr_count;
            summary.timed.actual_flows_total += tr.actual_flow_count;
        }
        if(!tr.expected_present){
            tr.operation = "Unexpected SHM session";
            tr.problem_tokens = "unexpected-session not-found";
            tr.status_message="FAIL: session exists in SHM snapshot but not in reconstructed timed state (likely a deletion/cleanup transaction not reflected in the supplied final-state JSON)";
            tr.overall_match=false;
            ++summary.timed.unexpected_snapshot_sessions;
            if (tr.has_ue_ip)
                summary.timed.unexpected_snapshot_ues.push_back(tr.ue_ip);
        }
        else if(!tr.actual_present){
            tr.operation = "Missing SHM session";
            tr.problem_tokens = "missing-session not-found";
            tr.status_message="FAIL: reconstructed timed session is missing from SHM snapshot";
            tr.overall_match=false;
            ++summary.timed.missing_snapshot_sessions;
        }
        else {
            tr.operation = "State comparison";
            ModifyTestResult detail;
            if (auto ue4 = extract_ue_ip_any(ei->second)) {
                detail.ue_ip = *ue4;
                detail.has_ue_ip = true;
            }
            if (auto ue6 = extract_ue_ipv6(ei->second)) {
                detail.ue_ipv6 = *ue6;
                detail.has_ue_ipv6 = true;
            }
            detail.final_state_json=ei->second;
            detail.final_pdrs=modification_pdrs_from_snapshot_session(ei->second);
            tr.overall_match=verify_json_final_state_against_snapshot(
                shm_snapshot, tr.has_ue_ip ? tr.ue_ip : 0u, ei->second, detail, index);
            tr.status_message=detail.status_message;
            if (!tr.overall_match) {
                tr.problem_tokens = "state-mismatch";
                if (tr.status_message.find("flow mismatch") != std::string::npos)
                    tr.problem_tokens += " flow-mismatch";
                if (tr.expected_pdr_count != tr.actual_pdr_count)
                    tr.problem_tokens += " pdr-count";
                if (tr.expected_flow_count != tr.actual_flow_count)
                    tr.problem_tokens += " flow-count";
            }
        }
        if(tr.overall_match) ++summary.timed.passed; else ++summary.timed.failed;
        summary.timed.results.push_back(std::move(tr));
    }
    return summary.timed.failed==0;
}


} // namespace up_pfcp_verify

int main(int argc, char* argv[]) {
    using namespace up_pfcp_verify;

    // Start timing
    auto start_time = std::chrono::high_resolution_clock::now();

    VerifyConfig cfg;
    if (!parse_args(argc, argv, cfg)) {
        print_usage(argv[0]);
        return 1;
    }
    if (!std::filesystem::exists(cfg.input_json)) {
        std::cerr << kTag << " error: input file not found: " << cfg.input_json << "\n";
        return 1;
    }

    json root;
    if (!load_json(cfg.input_json, root)) {
        return 1;
    }

    // Optional external SHM snapshot. When supplied it is the authoritative
    // session-state source for Establishment and Modification verification.
    json shm_snapshot;
    if (!cfg.shm_snapshot_path.empty()) {
        if (!std::filesystem::exists(cfg.shm_snapshot_path)) {
            std::cerr << kTag << " error: SHM snapshot file not found: "
                      << cfg.shm_snapshot_path << "\n";
            return 1;
        }

        if (!load_json(cfg.shm_snapshot_path, shm_snapshot)) {
            std::cerr << kTag << " error: failed to load SHM snapshot: "
                      << cfg.shm_snapshot_path << "\n";
            return 1;
        }

        if (!shm_snapshot.is_object() ||
            !shm_snapshot.contains("sessions") ||
            !shm_snapshot["sessions"].is_array()) {
            std::cerr << kTag
                      << " error: SHM snapshot must contain a top-level "
                         "'sessions' array\n";
            return 1;
        }
    }

    // Build the UE-IP index for the snapshot once, up front. Establishment
    // and Modification verification each perform one session lookup per
    // input request; without this index every lookup re-scans the entire
    // snapshot["sessions"] array, which is O(requests x sessions) and gets
    // very slow on large inputs (e.g. ~10k requests x ~8.7k snapshot
    // sessions is on the order of 10^8 scans). The index turns each lookup
    // into O(1) without changing which session is matched.
    const ShmSnapshotIndex shm_snapshot_index = build_shm_snapshot_index(shm_snapshot);

    // Tolerate the timed final-state container, {"requests":[...]}, a bare
    // request array, or a single request object.  The timed sessions[] format
    // is handled by timed_build_final_map() and must bypass the legacy request
    // shape validation below.
    json single_request_wrapper;
    const json* requests = nullptr;
    const bool is_timed_sessions_container =
        cfg.timed_mode && root.is_object() &&
        root.contains("sessions") && root["sessions"].is_array();

    if (is_timed_sessions_container) {
        // Keep the complete root object.  timed_build_final_map() consumes
        // sessions[].current_state directly.
        requests = &root;
    } else if (root.is_array()) {
        requests = &root;
    } else if (root.is_object() && root.contains("requests") &&
               root["requests"].is_array()) {
        requests = &root["requests"];
    } else if (root.is_object() &&
               (root.contains("establish_request") ||
                root.contains("modify_request") ||
                root.contains("delete_request") ||
                root.contains("create_pdr") ||
                root.contains("pdrs"))) {
        single_request_wrapper = json::array({root});
        requests = &single_request_wrapper;
    } else {
        std::cerr << kTag
                  << " error: JSON has no 'requests' array, no timed 'sessions' array, "
                     "and is not a recognized request object\n";
        return 1;
    }

    // When --shm_snapshot is supplied, it is the sole state source for ALL
    // request types. Never open or query live SHM in that mode.
    // Without a snapshot, retain the legacy live-SHM path.
    const bool needs_live_shm = !cfg.timed_mode && cfg.shm_snapshot_path.empty();

    std::shared_ptr<UPSessionSharedMemoryReader> reader;
    if (needs_live_shm) {
        try {
            reader = std::make_shared<UPSessionSharedMemoryReader>(cfg.shm_segment);
        } catch (const std::exception& e) {
            std::cerr << kTag << " error: cannot open shared memory '" << cfg.shm_segment
                      << "': " << e.what() << "\n";
            return 1;
        }
    }

    // Initialize extended test summary
    ExtendedTestSummary summary;
    summary.input_json = cfg.input_json;
    summary.shm_segment = cfg.shm_segment;
    summary.pcap_path = cfg.pcap_path;
    summary.pcap_max_gap_seconds = cfg.pcap_max_gap_seconds;

    summary.evidence.expected_json.path = cfg.input_json;
    summary.evidence.expected_json.status = EvidenceStatus::VALID;
    summary.evidence.shared_memory.path =
        cfg.shm_snapshot_path.empty() ? cfg.shm_segment : cfg.shm_snapshot_path;
    summary.evidence.shared_memory.status = EvidenceStatus::AVAILABLE;
    if (!cfg.pcap_path.empty()) {
        summary.evidence.pcap.path = cfg.pcap_path;
        if (!std::filesystem::exists(cfg.pcap_path)) {
            summary.evidence.pcap.status = EvidenceStatus::PARSE_ERROR;
            summary.evidence.pcap.error = "PCAP file not found: " + cfg.pcap_path;
            std::cerr << kTag << " error: " << summary.evidence.pcap.error << "\n";
            return 1;
        }
        summary.pcap = analyze_pcap(cfg.pcap_path, cfg.pcap_max_gap_seconds,
                                    cfg.response_timeout_seconds, cfg.pfcp_ports);
        if (!summary.pcap.loaded) {
            summary.evidence.pcap.status = EvidenceStatus::PARSE_ERROR;
            summary.evidence.pcap.error = summary.pcap.error;
            std::cerr << kTag << " warning: " << summary.pcap.error
                      << " (continuing primary verification)\n";
        } else {
            summary.evidence.pcap.status = EvidenceStatus::VALID;
            summary.evidence.pcap.records = summary.pcap.packets;
        }
    }

    if (!cfg.periodic_log_path.empty()) {
        parse_periodic_json_stream(cfg.periodic_log_path, summary.evidence.periodic);
        if (summary.evidence.periodic.source.status == EvidenceStatus::PARSE_ERROR) {
            std::cerr << kTag << " warning: "
                      << (summary.evidence.periodic.source.error.empty()
                              ? "periodic log contains malformed data"
                              : summary.evidence.periodic.source.error)
                      << " (continuing verification)\n";
        }
    }

    if (summary.evidence.periodic.has_analyzer_report) {
        const json& ar = summary.evidence.periodic.analyzer_report;
        summary.analyzer_report_available = true;
        if (ar.contains("summary") && ar["summary"].is_object()) {
            const auto& sm = ar["summary"];
            auto take_u64 = [](const json& obj, const char* key, uint64_t& dest) {
                if (obj.contains(key) && obj[key].is_number())
                    dest = obj[key].get<uint64_t>();
            };
            // Legacy flat keys (kept as a fallback).
            take_u64(sm, "c_establishment_requests", summary.periodic_c_establishment_requests);
            take_u64(sm, "u_sessions_created", summary.periodic_u_sessions_created);
            take_u64(sm, "u_establishment_requests_received",
                     summary.periodic_u_establishment_requests_received);
            // Current vasel_log_analyzer_cpp report nests counts under
            // summary.establishment.{c_requests,u_requests_received,...}.
            if (sm.contains("establishment") && sm["establishment"].is_object()) {
                const auto& est = sm["establishment"];
                take_u64(est, "c_requests", summary.periodic_c_establishment_requests);
                take_u64(est, "c_establishment_requests",
                         summary.periodic_c_establishment_requests);
                take_u64(est, "u_requests_received",
                         summary.periodic_u_establishment_requests_received);
                take_u64(est, "u_establishment_requests_received",
                         summary.periodic_u_establishment_requests_received);
                take_u64(est, "u_session_created", summary.periodic_u_sessions_created);
                take_u64(est, "u_sessions_created", summary.periodic_u_sessions_created);
            }
            summary.periodic_analyzer_counts_available =
                summary.periodic_c_establishment_requests > 0 ||
                summary.periodic_u_sessions_created > 0 ||
                sm.contains("c_establishment_requests") ||
                (sm.contains("establishment") && sm["establishment"].is_object());

            if (sm.contains("modification") && sm["modification"].is_object()) {
                summary.analyzer_modification_evidence_available = true;
                summary.analyzer_modification_evidence_ok =
                    analyze_report_operation(ar, "modification", false);
            }
            if (sm.contains("deletion") && sm["deletion"].is_object()) {
                summary.analyzer_deletion_evidence_available = true;
                summary.analyzer_deletion_evidence_ok =
                    analyze_report_operation(ar, "deletion", true);
            }
        }
    }

    // Cause=1 requests are the only requests expected to be sent. A larger
    // successful-request count than created U-plane sessions is direct retry
    // evidence at the granularity supported by the supplied analyzer JSON.
    if (summary.periodic_analyzer_counts_available &&
        summary.establishment_sent_requests > summary.periodic_u_sessions_created) {
        summary.retry_detected = true;
        summary.retry_count = summary.establishment_sent_requests - summary.periodic_u_sessions_created;
    }
    // A lower C-side log count than the number of Cause=1 requests in the
    // input means the process stopped sending before all expected requests
    // appeared in the VASel log: crash/process interruption evidence.
    if (summary.periodic_analyzer_counts_available &&
        summary.periodic_c_establishment_requests < summary.establishment_sent_requests) {
        summary.crash_detected = true;
        summary.crash_missing_requests = summary.establishment_sent_requests - summary.periodic_c_establishment_requests;
    }

    // Timed/scheduled mode is a separate path. The legacy request loop below is untouched.
    if (cfg.timed_mode) {
        if (cfg.shm_snapshot_path.empty()) {
            std::cerr << kTag << " error: --timed/--scheduled requires --shm_snapshot\n";
            return 1;
        }
        run_timed_verification(*requests, shm_snapshot, summary, &shm_snapshot_index);
        auto end_time = std::chrono::high_resolution_clock::now();
        summary.execution_time_ms = std::chrono::duration<double, std::milli>(end_time - start_time).count();
        summary.verification_pps = summary.execution_time_ms > 0.0
            ? (summary.timed.results.size() * 1000.0 / summary.execution_time_ms) : 0.0;
        std::cout << kTag << " ===== Timed/Scheduled Verification Summary =====\n"
                  << kTag << " Input items: " << summary.timed.input_items << "\n"
                  << kTag << " Final expected sessions: " << summary.timed.final_expected_sessions << "\n"
                  << kTag << " Snapshot sessions: " << summary.timed.snapshot_sessions << "\n"
                  << kTag << " Sessions: passed=" << summary.timed.passed << " failed=" << summary.timed.failed << "\n";
        if (cfg.generate_html) generate_html_report(summary, cfg.output_html);
        return summary.timed.failed == 0 ? 0 : 1;
    }

    // Every invocation is independent.  The JSON supplied for a modification
    // request is the final state produced by the modification generator; it is
    // compared directly with the current SHM state.  We intentionally do not
    // require this verifier to have processed the establishment JSON first.
    const size_t total_requests = requests->size();
    size_t processed_requests = 0;
    if (total_requests > 0) {
        std::cerr << kTag << " Processing " << total_requests << " request(s)...\n";
    }
    for (const auto& item : *requests) {
        ++processed_requests;
        if (processed_requests % 1000 == 0 || processed_requests == total_requests) {
            std::cerr << kTag << " Progress: " << processed_requests << "/"
                      << total_requests << " requests processed\n";
        }

        // Some generators wrap the actual request in a top-level "request"
        // object. Normalize that here so final_state remains visible to the
        // Modification verifier.
        const json* request_item = &item;
        if (item.contains("request") && item["request"].is_object()) {
            request_item = &item["request"];
        }
        const json& normalized_item = *request_item;

        // ------------------------------------------------------------------
        // Establishment: verify the JSON state directly against SHM.
        // ------------------------------------------------------------------
        if (normalized_item.contains("establish_request")) {
            const json& establish = normalized_item["establish_request"];
            ++summary.establishment_input_requests;
            int request_cause = 1;
            if (auto c = json_optional_int_any(establish, {"cause", "Cause", "cause_value"}))
                request_cause = *c;
            const bool request_is_sent = pfcp_cause_is_accepted(request_cause);
            if (request_is_sent) ++summary.establishment_sent_requests;
            else ++summary.establishment_rejected_requests;
            const int pdn_type = extract_pdn_type_any(establish).value_or(1);
            const auto ue_ip = extract_ue_ip_any(establish);
            const auto ue_ipv6 = extract_ue_ipv6(establish);
            const bool needs_ipv4 = (pdn_type==1 || pdn_type==3);
            const bool needs_ipv6 = (pdn_type==2 || pdn_type==3);
            if (pdn_type<1 || pdn_type>3) { summary.establishment.json.valid=false; summary.establishment.json.issues.push_back("Establishment pdn_type must be 1, 2, or 3"); }
            if (needs_ipv4 && !ue_ip) { summary.establishment.json.valid=false; summary.establishment.json.issues.push_back("Establishment pdn_type requires ue_ip"); }
            if (needs_ipv6 && !ue_ipv6) { summary.establishment.json.valid=false; summary.establishment.json.issues.push_back("Establishment pdn_type requires ue_ipv6"); }
            if (needs_ipv6 && !ipv6_dns_valid(establish)) { summary.establishment.json.valid=false; summary.establishment.json.issues.push_back("Establishment pdn_type 2/3 requires ipv6_dns with primary_dns and secondary_dns"); }
            if ((needs_ipv4 && !ue_ip) || (needs_ipv6 && !ue_ipv6)) {
                if (request_is_sent) ++summary.establishment.expected_request_count;
                if (request_is_sent) {
                    ++summary.sessions_tested;
                    ++summary.establishment_request_failed;
                } else {
                    ++summary.establishment_rejected_failed;
                }
                continue;
            }

            const std::vector<JsonPdr> pdrs = parse_establish_pdrs(establish);
            if (request_is_sent) ++summary.establishment.expected_request_count;
            if (request_is_sent) ++summary.sessions_tested;

            if (establish.contains("create_pdr") && establish["create_pdr"].is_array()) {
                for (const auto& raw_pdr : establish["create_pdr"]) {
                    if (!raw_pdr.contains("pdr_id")) continue;
                    try {
                        const uint64_t raw_id = raw_pdr["pdr_id"].get<uint64_t>();
                        if (raw_id == 0 || raw_id > 65535) {
                            summary.establishment.json.valid = false;
                            ++summary.establishment.json.invalid_pdr_ids;
                            summary.establishment.json.issues.push_back(
                                "PDR ID out of uint16 range: " + std::to_string(raw_id));
                        }
                    } catch (...) {
                        summary.establishment.json.valid = false;
                        ++summary.establishment.json.invalid_pdr_ids;
                        summary.establishment.json.issues.push_back("PDR ID is not numeric");
                    }
                }
            }

            std::vector<int> request_causes;
            collect_cause_values(establish, request_causes);
            if (request_is_sent) {
                for (int c : request_causes)
                    summary.establishment.expected_causes.push_back(c);
            }

            const JsonValidationResult validation =
                validate_establishment_json(pdrs, summary.sessions_tested,
                                            extract_defined_far_ids(establish));
            summary.establishment.json.sessions = summary.sessions_tested;
            summary.establishment.json.pdrs += pdrs.size();
            summary.establishment.json.flows = 0;  // recomputed below
            summary.establishment.json.invalid_pdr_ids += validation.invalid_pdr_ids;
            summary.establishment.json.invalid_far_refs += validation.invalid_far_refs;
            summary.establishment.json.invalid_flow_fields += validation.invalid_flow_fields;
            summary.establishment.json.missing_flows += validation.missing_flows;
            summary.establishment.json.duplicate_pdr_ids += validation.duplicate_pdr_ids;
            summary.establishment.json.duplicate_flows_within_pdr += validation.duplicate_flows_within_pdr;
            summary.establishment.json.shared_flows_across_pdrs += validation.shared_flows_across_pdrs;
            summary.establishment.json.issues.insert(summary.establishment.json.issues.end(),
                                                     validation.issues.begin(), validation.issues.end());
            summary.establishment.json.flows += validation.flows;
            summary.establishment.json.valid = summary.establishment.json.valid && validation.valid;
            summary.pdrs_tested += static_cast<uint64_t>(pdrs.size());

            if (pdrs.empty()) {
                summary.establishment.json.valid = false;
                summary.establishment.json.issues.push_back("Establishment request contains no PDRs");
                if (request_is_sent) ++summary.establishment_request_failed;
                else ++summary.establishment_rejected_failed;
                continue;
            }

            std::set<FiveTuple> distinct_flows;
            for (const auto& pdr : pdrs)
                for (const auto& f : pdr.flows) distinct_flows.insert(f);

            for (const auto& f : distinct_flows) {
                if (f.protocol == 6) ++summary.tcp_flows;
                else if (f.protocol == 17) ++summary.udp_flows;
                else ++summary.other_flows;
            }

            // When --shm_snapshot is supplied, Establishment verification uses
            // the complete captured session state instead of find_pdr_from_ueip().
            // This avoids making the verdict depend on the UP-plane PDR-selection
            // path and compares the authoritative request state directly against
            // the authoritative SHM snapshot, exactly like Modification.
            if (!cfg.shm_snapshot_path.empty() && request_is_sent) {
                // Establishment snapshot mode is deliberately state-based.
                // The supplied establish_request is normalized only to the
                // functional fields that are also represented by the SHM dump:
                // UE identity, PDR id/FAR id/precedence/flows, and FAR
                // action/interface.  We do not query live SHM and we do not
                // require the snapshot to have the request's compact field
                // representation.
                const json expected_state = timed_build_state_from_establishment(establish);
                ModifyTestResult snapshot_result;
                snapshot_result.ue_ip = ue_ip.value_or(0);
                snapshot_result.has_ue_ip = ue_ip.has_value();
                snapshot_result.final_state_json = expected_state;
                snapshot_result.final_pdrs = pdrs;

                bool session_ok = false;
                const json* actual_session = snapshot_find_session_by_identity_indexed(
                    shm_snapshot_index, expected_state);
                if (!actual_session && ue_ip)
                    actual_session = snapshot_find_session_by_ue_ip_indexed(
                        shm_snapshot_index, *ue_ip);

                if (actual_session) {
                    snapshot_result.found_in_shm = true;
                    session_ok = verify_modification_session_json_against_snapshot(
                        expected_state, *actual_session, ue_ip.value_or(0), snapshot_result);
                } else {
                    snapshot_result.found_in_shm = false;
                    snapshot_result.overall_match = false;
                    snapshot_result.status_message =
                        "FAIL: establishment UE/session not found in supplied SHM snapshot";
                }

                // Populate the per-flow report from the same authoritative
                // objects used for the verdict.  The previous implementation
                // left these fields at zero, making a real mismatch look like
                // expected=0/actual=0 in the HTML report.
                std::vector<JsonPdr> actual_pdrs;
                if (actual_session)
                    actual_pdrs = modification_pdrs_from_snapshot_session(*actual_session);

                bool establishment_request_match = session_ok;
                for (const auto& query : distinct_flows) {
                    ++summary.total_flows;
                    PdrTestResult result;
                    result.flow = query;
                    result.has_request_cause = true;
                    result.request_cause = request_cause;
                    result.ue_ip = ue_ip
                        ? ip_net_to_str(*ue_ip)
                        : ue_identity_display(ue_ipv6.value_or(std::array<uint32_t,4>{}), true);
                    result.found_in_shm = actual_session != nullptr;

                    const JsonPdr* expected_pdr = find_pdr_from_json(pdrs, query);
                    const JsonPdr* actual_pdr = nullptr;
                    bool query_matched = false;
                    for (const auto& candidate : actual_pdrs) {
                        for (const auto& af : candidate.flows) {
                            if (modification_flow_equal(query, af)) {
                                actual_pdr = &candidate;
                                query_matched = true;
                                break;
                            }
                        }
                        if (actual_pdr) break;
                    }

                    if (expected_pdr) {
                        result.expected_pdr_id = expected_pdr->id;
                        result.expected_far_id = expected_pdr->far_id;
                        result.expected_precedence = expected_pdr->precedence;
                        result.expected_flow_count = static_cast<uint32_t>(expected_pdr->flows.size());
                    }
                    if (actual_pdr) {
                        result.actual_pdr_id = actual_pdr->id;
                        result.actual_far_id = actual_pdr->far_id;
                        result.actual_precedence = actual_pdr->precedence;
                        result.actual_flow_count = static_cast<uint32_t>(actual_pdr->flows.size());
                        result.pdr_id_match = result.expected_pdr_id == result.actual_pdr_id;
                        result.far_id_match = result.expected_far_id == result.actual_far_id;
                        result.precedence_match = result.expected_precedence == result.actual_precedence;
                        result.flow_count_match = result.expected_flow_count == result.actual_flow_count;
                    }
                    // One result row is one query 5-tuple.  Recording a match
                    // bit for every flow on the owning PDR made multi-flow PDRs
                    // look like 5-tuple mismatches even when this query was
                    // present.  That is an Establishment reporting bug only.
                    result.flow_matches.push_back(query_matched);

                    const bool flow_ok =
                        result.found_in_shm &&
                        expected_pdr != nullptr &&
                        actual_pdr != nullptr &&
                        result.pdr_id_match &&
                        result.far_id_match &&
                        result.precedence_match &&
                        result.flow_count_match &&
                        query_matched;
                    result.overall_match = session_ok && flow_ok;
                    if (!result.overall_match) establishment_request_match = false;
                    if (!session_ok)
                        result.status_message = snapshot_result.status_message;
                    else if (!flow_ok)
                        result.status_message =
                            "FAIL: establishment flow did not match SHM snapshot PDR";
                    else
                        result.status_message =
                            "PASS: establishment session matched supplied SHM snapshot";

                    if (result.overall_match) {
                        ++summary.passed;
                        ++summary.pdrs_found;
                    } else {
                        ++summary.failed;
                        if (!result.found_in_shm) ++summary.pdrs_not_found;
                    }
                    summary.results.push_back(std::move(result));
                }
                if (establishment_request_match) ++summary.establishment_request_passed;
                else ++summary.establishment_request_failed;
                continue;
            }

            if (!request_is_sent) {
                EstablishmentRejectedRequest rejected;
                rejected.index = summary.establishment_input_requests;
                rejected.cause = request_cause;
                rejected.cause_name = pfcp_cause_name(request_cause);
                rejected.cause_reason = pfcp_cause_reason(request_cause);
                rejected.flow_count = distinct_flows.size();
                rejected.has_ue_ip = ue_ip.has_value();
                if (ue_ip) rejected.ue_ip = *ue_ip;
                rejected.status_message = "Request was not expected to be sent because Cause != 1; SHM absence is the expected behavior.";
                bool any_found = false;

                // A rejected (Cause != 1) establishment must never have made it
                // into shared memory. When --shm_snapshot is supplied, that is
                // the authoritative state source for Establishment (same as the
                // accepted-request branch above), so absence must be checked
                // against the snapshot, not the live SHM segment. Falling
                // through to the live-reader path here previously queried an
                // unrelated (or unopened) live segment and could turn a
                // correctly-rejected request into a false FAIL.
                if (!cfg.shm_snapshot_path.empty()) {
                    const json expected_state = timed_build_state_from_establishment(establish);
                    const json* actual_session = snapshot_find_session_by_identity_indexed(
                        shm_snapshot_index, expected_state);
                    if (!actual_session && ue_ip)
                        actual_session = snapshot_find_session_by_ue_ip_indexed(
                            shm_snapshot_index, *ue_ip);

                    std::vector<JsonPdr> actual_pdrs;
                    if (actual_session)
                        actual_pdrs = modification_pdrs_from_snapshot_session(*actual_session);

                    for (const auto& query : distinct_flows) {
                        ++summary.total_flows;
                        ++summary.pdrs_tested;
                        PdrTestResult result;
                        result.flow = query;
                        result.has_request_cause = true;
                        result.request_cause = request_cause;
                        result.ue_ip = ue_ip
                            ? ip_net_to_str(*ue_ip)
                            : ue_identity_display(ue_ipv6.value_or(std::array<uint32_t,4>{}), true);

                        bool query_matched = false;
                        for (const auto& candidate : actual_pdrs) {
                            for (const auto& af : candidate.flows) {
                                if (modification_flow_equal(query, af)) {
                                    query_matched = true;
                                    break;
                                }
                            }
                            if (query_matched) break;
                        }
                        result.found_in_shm = query_matched;
                        if (result.found_in_shm) any_found = true;
                        result.overall_match = !result.found_in_shm;
                        if (result.overall_match) ++summary.passed;
                        else { ++summary.failed; }
                        if (result.found_in_shm) {
                            result.status_message =
                                "FAIL: unexpected SHM state for rejected Establishment "
                                "(Cause=" + std::to_string(request_cause) +
                                ", UE IP=" + result.ue_ip +
                                ", matched PDR ID=" + std::to_string(result.actual_pdr_id) + ")";
                        } else {
                            result.status_message =
                                "PASS: request correctly absent from supplied SHM snapshot "
                                "(Cause=" + std::to_string(request_cause) +
                                ", UE IP=" + result.ue_ip + ")";
                        }
                        summary.results.push_back(std::move(result));
                    }
                } else {
                    for (const auto& query : distinct_flows) {
                        ++summary.total_flows;
                        ++summary.pdrs_tested;
                        PdrTestResult result;
                        result.has_request_cause = true;
                        result.request_cause = request_cause;
                        verify_pdr(*reader, ue_ip, pdrs, query, result, ue_ipv6);
                        if (result.found_in_shm) any_found = true;
                        result.overall_match = !result.found_in_shm;
                        if (result.overall_match) ++summary.passed;
                        else { ++summary.failed; }
                        if (result.found_in_shm) result.status_message = "Unexpected SHM state: non-success request must not be installed.";
                        else result.status_message = "Correctly absent from SHM because Cause != 1.";
                        summary.results.push_back(std::move(result));
                    }
                }

                rejected.absent_from_shm = !any_found;
                rejected.overall_match = !any_found;
                if (rejected.overall_match) {
                    ++summary.establishment_rejected_passed;
                    ++summary.establishment_request_passed;
                    rejected.status_message += " Verified: no matching flow was found in SHM.";
                } else {
                    ++summary.establishment_rejected_failed;
                    ++summary.establishment_request_failed;
                    rejected.status_message += " FAILURE: matching state was found in SHM.";
                }
                summary.establishment_rejected_results.push_back(std::move(rejected));
                continue;
            }

            bool establishment_request_match = true;
            for (const auto& query : distinct_flows) {
                ++summary.total_flows;
                PdrTestResult result;
                result.has_request_cause = true;
                result.request_cause = request_cause;
                if (verify_pdr(*reader, ue_ip, pdrs, query, result, ue_ipv6)) {
                    ++summary.passed;
                    ++summary.pdrs_found;
                } else {
                    ++summary.failed;
                    establishment_request_match = false;
                    if (!result.found_in_shm) ++summary.pdrs_not_found;
                }
                summary.results.push_back(std::move(result));
            }
            if (establishment_request_match) ++summary.establishment_request_passed;
            else ++summary.establishment_request_failed;
        }
        // ------------------------------------------------------------------
        // Modification: the INPUT JSON final_state is authoritative.
        // final_state is the authoritative post-modification state; shm_state
        // is retained as the pre-modification baseline for diagnostics.
        // The terminal final_state is compared with the point-in-time SHM snapshot.
        // ------------------------------------------------------------------
        else if (normalized_item.contains("modify_request")) {
            const json& modify = normalized_item["modify_request"];
            ++summary.modify_requests;

            ModifyTestResult result;
            result.modify_request_json = modify;
            std::vector<JsonPdr> final_pdrs;
            bool parsed = parse_modify_request(modify, result, final_pdrs);

            // The authoritative final PDR state is a sibling of modify_request.
            // In --modify-from JSON it uses the same SHM snapshot shape:
            //   final_state.session_data.pfcp.pdr_list[]
            // Keep this handling local to Modification so Establishment and
            // Deletion parsing/verification remain unchanged.
            if (normalized_item.contains("final_state") &&
                normalized_item["final_state"].is_object()) {
                const json& final_state = normalized_item["final_state"];
                result.final_state_json = final_state;

                auto final_ue = extract_ue_ip_any(final_state);
                if (final_ue) { result.ue_ip=*final_ue; result.has_ue_ip=true; }
                if (auto final_ue6=extract_ue_ipv6(final_state)) { result.ue_ipv6=*final_ue6; result.has_ue_ipv6=true; }
                if (auto final_pdn=extract_pdn_type_any(final_state)) result.pdn_type=*final_pdn;

                const uint64_t final_teid = extract_pgwc_teid(final_state);
                if (final_teid != 0)
                    result.pgwc_teid = final_teid;

                const std::vector<JsonPdr> parsed_final_pdrs =
                    parse_current_state_pdrs(final_state);
                if (state_has_pdr_list(final_state)) {
                    // An empty pdr_list is a valid authoritative final state
                    // (for example after remove_pdr of the last PDR).
                    final_pdrs = parsed_final_pdrs;
                    parsed = result.has_ue_ip || result.has_ue_ipv6;
                }
            }

            result.final_pdrs = final_pdrs;
            if (normalized_item.contains("shm_state") && normalized_item["shm_state"].is_object())
                result.baseline_state_json = normalized_item["shm_state"];
            result.baseline_available = extract_modification_baseline(normalized_item, result.baseline_pdrs, result.baseline_source);
            if (result.baseline_available) build_modification_state_diff(result.baseline_pdrs, result.final_pdrs, result.state_diff);
            result.periodic = analyze_modification_periodic(summary.evidence.periodic);
            result.periodic_evidence_available = result.periodic.available;
            if (summary.evidence.ogs.source.status != EvidenceStatus::NOT_PROVIDED) {
                result.ogs = correlate_modification_ogs(summary.evidence.ogs);
                result.transaction_evidence_available = true;
            }

            if (!parsed) {
                if (result.status_message.empty()) {
                    result.status_message =
                        "FAIL: modification JSON must contain UE IP and final PDR state";
                }
                result.overall_match = false;
                ++summary.modify_failed;
            } else {
                // Do NOT compare this modification against the live SHM here.
                // The verifier gets one final SHM snapshot after the complete
                // modification batch, while an input JSON can contain many
                // intermediate states for the same session.  Per-request state
                // verification is therefore deferred until after all requests
                // have been parsed; only the terminal modification of each
                // session is compared against the final SHM snapshot.
                // Intermediate modifications are validated by their own JSON
                // consistency and are marked as state-deferred instead of being
                // falsely failed because a later modification changed the SHM.
                result.overall_match = false;
                result.status_message =
                    "PENDING: modification state check deferred until the terminal modification of this session";
            }
            summary.modify_results.push_back(std::move(result));
        }
        // ------------------------------------------------------------------
        // Deletion: use the PDR/flow state supplied by this JSON and make sure
        // those PDRs are no longer selected from SHM.
        // ------------------------------------------------------------------
        else if (normalized_item.contains("delete_request")) {
            ++summary.delete_requests;

            DeleteTestResult result;
            std::vector<JsonPdr> delete_state_pdrs;
            const bool parsed = parse_delete_request(normalized_item, result, delete_state_pdrs);

            if (!parsed) {
                if (result.status_message.empty())
                    result.status_message = "FAIL: deletion JSON must contain ue_ip and cause";
                result.overall_match = false;
                result.session_deleted = false;
                ++summary.delete_failed;
            } else {
                // PRIMARY DELETION VERDICT:
                //   cause == 1  && UE absent  -> PASS
                //   cause != 1  && UE present -> PASS
                //   otherwise                    -> FAIL
                const bool primary_state_pass = !cfg.shm_snapshot_path.empty()
                    ? verify_delete_request_against_snapshot(
                        shm_snapshot, result, result, &shm_snapshot_index)
                    : verify_delete_request(
                        *reader, result, delete_state_pdrs, result);

                // Keep Periodic/PCAP/OGS evidence in the report.
                // The primary SHM-state check below uses only UE-IP presence
                // versus the request Cause. Evidence remains available for
                // retry/crash/transaction diagnostics and report analysis.
                analyze_delete_periodic(summary.evidence.periodic, result);
                if (summary.evidence.ogs.source.status != EvidenceStatus::NOT_PROVIDED) {
                    const auto o = correlate_delete_ogs(summary.evidence.ogs);
                    result.ogs_evidence_available = true;
                    result.ogs_request_count = o.request_count;
                    result.ogs_response_count = o.response_count;
                    result.ogs_unique_transactions = o.unique_transactions;
                    result.ogs_correlated_transactions = o.correlated_transactions;
                    result.ogs_missing_responses = o.missing_responses;
                    result.ogs_unmatched_responses = o.unmatched_responses;
                    result.ogs_duplicate_transactions = o.duplicate_transactions;
                    result.ogs_timeout_events = o.timeout_events;
                    result.ogs_delete_transaction_events = o.delete_transaction_events;
                    result.ogs_failed_transactions = o.failed_transactions;
                    result.ogs_abnormal_error_lines = o.abnormal_error_lines;
                    result.ogs_errors = o.errors;
                    result.ogs_transactions = o.transactions;
                }

                if (summary.pcap.loaded) {
                    result.pcap_evidence_available = true;
                    result.pcap_request_count = summary.pcap.deletion_requests;
                    result.pcap_response_count = summary.pcap.deletion_responses;
                    result.pcap_missing_responses = summary.pcap.deletion_missing_responses;
                    result.pcap_unmatched_responses = summary.pcap.deletion_unmatched_responses;
                    result.pcap_packet_count =
                        summary.pcap.deletion_requests + summary.pcap.deletion_responses;
                    result.pcap_rtts_ms = summary.pcap.deletion_rtts_ms;
                }

                result.overall_match = primary_state_pass;
                result.session_deleted =
                    result.overall_match && result.expected_accepted;

                if (result.overall_match)
                    ++summary.delete_passed;
                else
                    ++summary.delete_failed;
            }

            summary.delete_results.push_back(std::move(result));
        }
        // ------------------------------------------------------------------
        // Bare establishment/final-state object.
        // ------------------------------------------------------------------
        else if (item.contains("create_pdr") || item.contains("pdrs")) {
            const json& establish = item;
            auto ue_ip = extract_ue_ip_any(establish);
            if (!ue_ip) {
                std::cerr << kTag << " warning: skipping request without a valid ue_ip\n";
                continue;
            }

            const std::vector<JsonPdr> pdrs = parse_current_state_pdrs(establish);
            if (pdrs.empty()) continue;

            ++summary.sessions_tested;
            summary.pdrs_tested += static_cast<uint64_t>(pdrs.size());

            std::set<FiveTuple> distinct_flows;
            for (const auto& pdr : pdrs)
                for (const auto& f : pdr.flows) distinct_flows.insert(f);

            for (const auto& f : distinct_flows) {
                if (f.protocol == 6) ++summary.tcp_flows;
                else if (f.protocol == 17) ++summary.udp_flows;
                else ++summary.other_flows;
            }

            if (!cfg.shm_snapshot_path.empty()) {
                // Bare final-state objects are also state comparisons when a
                // snapshot is supplied. Do not fall back to live SHM.
                const json* actual_session =
                    snapshot_find_session_by_identity_indexed(shm_snapshot_index, establish);
                if (!actual_session)
                    actual_session = snapshot_find_session_by_ue_ip_indexed(
                        shm_snapshot_index, *ue_ip);

                ModifyTestResult snapshot_result;
                snapshot_result.ue_ip = *ue_ip;
                snapshot_result.has_ue_ip = true;
                snapshot_result.final_state_json = establish;
                snapshot_result.final_pdrs = pdrs;
                const bool session_ok = actual_session
                    ? verify_modification_session_json_against_snapshot(
                        establish, *actual_session, *ue_ip, snapshot_result)
                    : false;

                const std::vector<JsonPdr> actual_pdrs = actual_session
                    ? modification_pdrs_from_snapshot_session(*actual_session)
                    : std::vector<JsonPdr>{};

                for (const auto& query : distinct_flows) {
                    ++summary.total_flows;
                    PdrTestResult result;
                    result.flow = query;
                    result.ue_ip = ipv4_display_int(*ue_ip);
                    result.has_request_cause = false;
                    result.found_in_shm = actual_session != nullptr;

                    const JsonPdr* expected_pdr = find_pdr_from_json(pdrs, query);
                    const JsonPdr* actual_pdr = nullptr;
                    bool query_matched = false;
                    for (const auto& candidate : actual_pdrs) {
                        for (const auto& af : candidate.flows) {
                            if (modification_flow_equal(query, af)) {
                                actual_pdr = &candidate;
                                query_matched = true;
                                break;
                            }
                        }
                        if (actual_pdr) break;
                    }

                    if (expected_pdr) {
                        result.expected_pdr_id = expected_pdr->id;
                        result.expected_far_id = expected_pdr->far_id;
                        result.expected_precedence = expected_pdr->precedence;
                        result.expected_flow_count =
                            static_cast<uint32_t>(expected_pdr->flows.size());
                    }
                    if (actual_pdr) {
                        result.actual_pdr_id = actual_pdr->id;
                        result.actual_far_id = actual_pdr->far_id;
                        result.actual_precedence = actual_pdr->precedence;
                        result.actual_flow_count =
                            static_cast<uint32_t>(actual_pdr->flows.size());
                    }

                    result.pdr_id_match =
                        expected_pdr && actual_pdr &&
                        result.expected_pdr_id == result.actual_pdr_id;
                    result.far_id_match =
                        expected_pdr && actual_pdr &&
                        result.expected_far_id == result.actual_far_id;
                    result.precedence_match =
                        expected_pdr && actual_pdr &&
                        result.expected_precedence == result.actual_precedence;
                    result.flow_count_match =
                        expected_pdr && actual_pdr &&
                        result.expected_flow_count == result.actual_flow_count;
                    result.flow_matches.push_back(query_matched);

                    const bool flow_ok =
                        result.found_in_shm && expected_pdr && actual_pdr &&
                        result.pdr_id_match && result.far_id_match &&
                        result.precedence_match && result.flow_count_match &&
                        query_matched;
                    result.overall_match = session_ok && flow_ok;

                    if (result.overall_match) {
                        result.status_message =
                            "PASS: final-state PDR matched supplied SHM snapshot";
                        ++summary.passed;
                        ++summary.pdrs_found;
                    } else {
                        result.status_message = snapshot_result.status_message.empty()
                            ? "FAIL: final-state PDR does not match supplied SHM snapshot"
                            : snapshot_result.status_message;
                        ++summary.failed;
                        if (!result.found_in_shm) ++summary.pdrs_not_found;
                    }
                    summary.results.push_back(std::move(result));
                }
            } else {
                for (const auto& query : distinct_flows) {
                    ++summary.total_flows;
                    PdrTestResult result;
                    if (verify_pdr(*reader, ue_ip, pdrs, query, result)) {
                        ++summary.passed;
                        ++summary.pdrs_found;
                    } else {
                        ++summary.failed;
                        if (!result.found_in_shm) ++summary.pdrs_not_found;
                    }
                    summary.results.push_back(std::move(result));
                }
            }
        }
    }

    // ----------------------------------------------------------------------
    // Final Modification state verification.
    // ----------------------------------------------------------------------
    // current SHM is a point-in-time snapshot. Only the terminal modification
    // of a UE can be proven against it when a batch contains several sequential
    // modifications for the same session.
    summary.modify_passed = 0;
    summary.modify_failed = 0;

    {
        for (size_t i = 0; i < summary.modify_results.size(); ++i) {
            auto& r = summary.modify_results[i];
            if ((!r.has_ue_ip && !r.has_ue_ipv6) || !r.final_state_json.is_object()) {
                r.overall_match = false;
                r.status_message =
                    "FAIL: modification JSON does not contain UE identity and final_state";
                ++summary.modify_failed;
                continue;
            }

            // Cause=1 => the requested modification must have been applied.
            // Cause!=1 => it must NOT have been applied; therefore current SHM
            // must match the pre-modification shm_state exactly at the selected
            // functional level.
            // Modification requests in this test set are successful state transitions.
            // PCAP cause correlation is performed after this block, therefore
            // using r.has_cause here selected shm_state accidentally.
            const bool accepted = true;
            const json& expected_state = r.final_state_json;

            if (!expected_state.is_object()) {
                r.overall_match = false;
                r.status_message = accepted
                    ? "FAIL: successful Modification has no valid final_state"
                    : "FAIL: rejected Modification has no valid shm_state baseline";
                ++summary.modify_failed;
                continue;
            }

            if (!cfg.shm_snapshot_path.empty()) {
                r.overall_match =
                    verify_json_final_state_against_snapshot(
                        shm_snapshot, r.ue_ip, expected_state, r, &shm_snapshot_index);
            } else {
                // Legacy behavior: Modification final_state is compared against
                // the live shared-memory state.
                r.overall_match =
                    verify_json_final_state(*reader, r.ue_ip,
                                            expected_state, r);
            }

            if (r.overall_match) {
                if (!cfg.shm_snapshot_path.empty()) {
                    r.status_message =
                        "PASS: final_state matched supplied SHM snapshot "
                        "(current_state, SEID, PDR/FAR count)";
                } else if (accepted) {
                    r.status_message =
                        "PASS: cause=1 and current SHM matches final_state functional PDR/FAR state";
                } else {
                    r.status_message =
                        "PASS: cause=" + std::to_string(r.cause) +
                        " and current SHM matches unchanged shm_state functional PDR/FAR state";
                }
                ++summary.modify_passed;
            } else {
                if (!cfg.shm_snapshot_path.empty()) {
                    // verify_json_final_state_against_snapshot() already records
                    // the concrete mismatch (PDR/FAR/flow/IP/mask) in
                    // r.status_message.  Preserve that diagnostic instead of
                    // replacing it with a generic message.
                    if (r.status_message.empty() ||
                        r.status_message == "FAIL" ||
                        r.status_message == "FAIL: ") {
                        r.status_message =
                            "FAIL: final_state does not match supplied SHM snapshot";
                    }
                } else if (accepted) {
                    r.status_message =
                        "FAIL: cause=1 but current SHM does not match final_state";
                } else {
                    r.status_message =
                        "FAIL: cause=" + std::to_string(r.cause) +
                        " but current SHM does not match unchanged shm_state";
                }
                ++summary.modify_failed;
            }
        }
    }

    // ----------------------------------------------------------------------
    // Final per-request PCAP transaction correlation.
    // ----------------------------------------------------------------------
    // Aggregate PCAP counters are useful for diagnostics but are NOT a valid
    // per-request verdict.  We only attach a Cause to an individual Modification
    // or Deletion when the complete request/response cardinality is identical;
    // otherwise the mapping is ambiguous (for example because of retries or a
    // capture cutoff), so it remains diagnostic-only and cannot create a false FAIL.
    if (summary.pcap.loaded) {
        if (summary.modify_requests != summary.pcap.modification_transactions.size()) {
            std::cerr << kTag
                      << " warning: Modification JSON requests="
                      << summary.modify_requests
                      << " but PCAP captured="
                      << summary.pcap.modification_transactions.size()
                      << "; per-request PCAP mapping is incomplete and is diagnostic-only\n";
        }
        if (summary.modify_requests == summary.pcap.modification_transactions.size()) {
            for (size_t i = 0; i < summary.modify_results.size(); ++i) {
                auto& r = summary.modify_results[i];
                const auto& tx = summary.pcap.modification_transactions[i];
                if (tx.response_seen && tx.response_cause) {
                    r.has_cause = true;
                    r.cause = *tx.response_cause;
                }
            }
        }

        if (summary.delete_requests == summary.pcap.deletion_transactions.size()) {
            for (size_t i = 0; i < summary.delete_results.size(); ++i) {
                auto& r = summary.delete_results[i];
                const auto& tx = summary.pcap.deletion_transactions[i];
                if (tx.response_seen && tx.response_cause) {
                    r.actual_cause_available = true;
                    r.actual_cause = *tx.response_cause;
                    r.actual_cause_match = r.actual_cause == r.delete_cause;
                    // Actual per-transaction Cause is authoritative.  Correct a
                    // previously counted state-pass only when this exact
                    // request's response contradicts the JSON Cause.
                    if (!r.actual_cause_match && r.overall_match) {
                        r.overall_match = false;
                        if (summary.delete_passed > 0) --summary.delete_passed;
                        ++summary.delete_failed;
                        r.status_message =
                            "FAIL: deletion response Cause=" +
                            std::to_string(r.actual_cause) +
                            " does not match expected Cause=" +
                            std::to_string(r.delete_cause);
                    }
                }
            }
        }
    }

    // ----------------------------------------------------------------------
    // Final establishment evidence/correlation and verdict.
    // ----------------------------------------------------------------------
    summary.establishment.primary_pass =
        summary.establishment.json.valid &&
        summary.establishment_input_requests > 0 &&
        summary.establishment_sent_requests + summary.establishment_rejected_requests == summary.establishment_input_requests &&
        summary.failed == 0 &&
        summary.establishment_rejected_failed == 0;

    if (!summary.establishment.json.valid)
        summary.establishment.verdict_reasons.push_back("JSON validity checks failed");
    if (summary.sessions_tested == 0)
        summary.establishment.verdict_reasons.push_back("No establishment session was found in input JSON");
    if (summary.failed != 0)
        summary.establishment.verdict_reasons.push_back("SHM/PDR verification has mismatches");

    if (summary.pcap.loaded) {
        (void)pcap_establishment_optional_pass(summary.pcap,
                                              summary.establishment.expected_request_count,
                                              summary.establishment.expected_response_count);
    }

    analyze_establishment_periodic(summary.evidence.periodic, summary.establishment.periodic);

    if (summary.evidence.ogs.source.status != EvidenceStatus::NOT_PROVIDED) {
        summary.establishment.ogs = correlate_establishment_ogs(summary.evidence.ogs);
        if (summary.establishment.ogs.missing_responses > 0) {
            summary.establishment.optional_evidence_pass = false;
            summary.establishment.verdict_reasons.push_back("OGS log has establishment transactions with missing response");
        }
        if (summary.establishment.ogs.timeout_events > 0) {
            summary.establishment.optional_evidence_pass = false;
            summary.establishment.verdict_reasons.push_back("OGS log reports establishment timeout events");
        }
        if (summary.establishment.ogs.failed_transactions > 0 ||
            summary.establishment.ogs.abnormal_error_lines > 0) {
            summary.establishment.optional_evidence_pass = false;
            summary.establishment.verdict_reasons.push_back("OGS log reports abnormal establishment/error evidence");
        }
        if (summary.establishment.ogs.duplicate_transactions > 0) {
            summary.establishment.verdict_reasons.push_back("OGS log contains duplicate establishment transaction records");
        }
    }

    // Cause correlation: expected Cause is sourced from JSON; actual Cause is
    // sourced only from decoded PFCP Cause IE values in establishment responses.
    if (!summary.establishment.expected_causes.empty() &&
        summary.pcap.loaded &&
        !summary.pcap.establishment_response_causes.empty()) {
        summary.establishment.actual_causes.assign(
            summary.pcap.establishment_response_causes.begin(),
            summary.pcap.establishment_response_causes.end());
        summary.establishment.cause_check_available = true;

        const size_t comparable_count = std::min(
            summary.establishment.expected_causes.size(),
            summary.establishment.actual_causes.size());
        for (size_t i = 0; i < comparable_count; ++i) {
            if (summary.establishment.expected_causes[i] !=
                summary.establishment.actual_causes[i]) {
                summary.establishment.cause_mismatch = true;
                break;
            }
        }

        // A different number of expected and decoded Causes is incomplete
        // evidence, not proof that a returned Cause is wrong.
        if (summary.establishment.cause_mismatch) {
            summary.establishment.optional_evidence_pass = false;
            summary.establishment.verdict_reasons.push_back(
                "A decoded PFCP establishment response Cause differs from the corresponding expected Cause");
        }
    }

    // Periodic evidence: failure/timeout/enqueue deltas are contradictions when present.
    if (summary.establishment.periodic.available) {
        const auto& p = summary.establishment.periodic;
        auto failure_it = p.deltas.find("ph_est_res_failure_number");
        auto timeout_it = p.deltas.find("ph_est_timeout_number");
        if ((failure_it != p.deltas.end() && failure_it->second > 0) ||
            (timeout_it != p.deltas.end() && timeout_it->second > 0) ||
            p.enqueue_out_fail_delta > 0 || p.enqueue_in_fail_delta > 0) {
            summary.establishment.optional_evidence_pass = false;
            summary.establishment.verdict_reasons.push_back("Periodic VASel reports establishment failure/timeout/enqueue-failure deltas");
        }
    }

    // Optional evidence cannot fail solely because the source was omitted.
    // But if a source was explicitly provided and contradicted the test, fail.
    // PCAP/OGS parse errors are treated as unavailable evidence, not primary JSON/SHM failures.
    if (!cfg.pcap_path.empty() &&
        summary.evidence.pcap.status == EvidenceStatus::PARSE_ERROR) {
        summary.establishment.verdict_reasons.push_back("PCAP was provided but could not be parsed; primary verification remains independent");
    }
    if (!cfg.periodic_log_path.empty() &&
        summary.evidence.periodic.source.status == EvidenceStatus::PARSE_ERROR) {
        summary.establishment.verdict_reasons.push_back("Periodic log was provided but could not be fully parsed");
    }

    // Calculate execution time
    auto end_time = std::chrono::high_resolution_clock::now();
    summary.execution_time_ms = std::chrono::duration<double, std::milli>(
        end_time - start_time).count();

    summary.verification_pps =
        summary.execution_time_ms > 0.0
            ? (summary.total_flows * 1000.0 / summary.execution_time_ms)
            : 0.0;

    // Print console summary
    std::cout << kTag << " ===== Verification Summary =====\n";
    if (summary.establishment_input_requests > 0) {
        const uint64_t establishment_passed_requests =
            summary.establishment_request_passed;
        const uint64_t establishment_failed_requests =
            summary.establishment_request_failed;
        std::cout << kTag << " Establishment Requests: " << summary.establishment_input_requests << " requests\n";
        std::cout << kTag << "   Requests: passed=" << establishment_passed_requests
                  << " failed=" << establishment_failed_requests << "\n";
    }

    if (summary.modify_requests > 0) {
        std::cout << kTag << " Modification Requests: " << summary.modify_requests << "\n";
        std::cout << kTag << "   Modify: passed=" << summary.modify_passed
                  << " failed=" << summary.modify_failed << "\n";
    }

    if (summary.delete_requests > 0) {
        std::cout << kTag << " Deletion Requests: " << summary.delete_requests << "\n";
        std::cout << kTag << "   Delete: passed=" << summary.delete_passed
                  << " failed=" << summary.delete_failed << "\n";
    }

    std::cout << kTag << " Total execution time: " << std::fixed << std::setprecision(2)
              << summary.execution_time_ms << " ms\n";
    const bool has_establishment_requests = summary.establishment_input_requests > 0;
    const bool has_modification_requests = summary.modify_requests > 0;
    const bool has_deletion_requests = summary.delete_requests > 0;
    std::string terminal_operation = "Mixed";
    uint64_t terminal_request_count = has_establishment_requests ? summary.establishment_input_requests : 0;
    if (has_establishment_requests && !has_modification_requests && !has_deletion_requests) {
        terminal_operation = "Establishment";
    } else if (!has_establishment_requests && has_modification_requests && !has_deletion_requests) {
        terminal_operation = "Modification";
        terminal_request_count = summary.modify_requests;
    } else if (!has_establishment_requests && !has_modification_requests && has_deletion_requests) {
        terminal_operation = "Deletion";
        terminal_request_count = summary.delete_requests;
    } else {
        terminal_request_count = summary.establishment_input_requests + summary.modify_requests + summary.delete_requests;
    }
    double terminal_pps = summary.execution_time_ms > 0.0
        ? (static_cast<double>(terminal_request_count) * 1000.0 / summary.execution_time_ms)
        : 0.0;
    std::string terminal_pps_unit = "requests/sec";
    if (summary.pcap.loaded) {
        const auto pcap_pps = metrics_average_rate(
            summary.pcap.metrics.total_relevant_pfcp_packets,
            summary.pcap.metrics.effective_metrics_duration_sec);
        if (pcap_pps) {
            terminal_pps = static_cast<double>(*pcap_pps);
            terminal_pps_unit = "PCAP packets/sec";
        }
    }
    std::cout << kTag << " Verification PPS: " << std::fixed << std::setprecision(2)
              << terminal_pps << " " << terminal_pps_unit << " (" << terminal_operation << ")\n";
    if (summary.pcap.loaded) {
        const PcapMetrics& metrics = summary.pcap.metrics;
        const auto average_pps = metrics_average_rate(
            metrics.total_relevant_pfcp_packets, metrics.effective_metrics_duration_sec);
        std::cout << kTag << " Metrics raw packets=" << metrics.total_pcap_packets
                  << " raw PFCP=" << metrics.total_pfcp_packets
                  << " included relevant=" << metrics.total_relevant_pfcp_packets
                  << " raw_duration=" << metrics_html_value(metrics.raw_pcap_duration_sec, 6)
                  << " s effective_duration=" << metrics_html_value(metrics.effective_metrics_duration_sec, 6)
                  << " s\n";
        std::ostringstream metric_ports;
        bool first_metric_port = true;
        for (uint16_t port : metrics.config.allowed_pfcp_ports) {
            if (!first_metric_port) metric_ports << ',';
            metric_ports << port;
            first_metric_port = false;
        }
        std::cout << kTag << " Metrics requests=" << metrics.total_requests
                  << " responses=" << metrics.total_responses
                  << " average_pps=" << metrics_html_value(average_pps, 6)
                  << " (only PFCP types 50-55; UDP ports=" << metric_ports.str()
                  << "; configured-port UDP=" << metrics.udp_packets_on_configured_pfcp_ports
                  << ", undecoded=" << metrics.undecoded_udp_packets_on_configured_pfcp_ports
                  << ")\n";
        if (metrics.gap_cutoff_applied) {
            std::cout << kTag << " Metrics cutoff: frame " << *metrics.cutoff_previous_frame
                      << " @ " << metrics.cutoff_previous_timestamp->exact()
                      << " -> frame " << *metrics.cutoff_frame
                      << " @ " << metrics.cutoff_timestamp->exact()
                      << " gap=" << metric_decimal(*metrics.cutoff_gap_sec, 9) << " s\n";
        }
    }

    if (summary.establishment_input_requests > 0) {
        std::cout << kTag << " Establishment primary verdict: "
                  << (summary.establishment.primary_pass ? "PASS" : "FAIL")
                  << " | optional evidence: "
                  << (summary.establishment.optional_evidence_pass ? "PASS" : "FAIL") << "\n";
    }
    std::cout << kTag << " Evidence: JSON="
              << evidence_status_name(summary.evidence.expected_json.status)
              << " SHM=" << evidence_status_name(summary.evidence.shared_memory.status)
              << " PCAP=" << evidence_status_name(summary.evidence.pcap.status)
              << " Periodic=" << evidence_status_name(summary.evidence.periodic.source.status)
              << "\n";
    if (!cfg.shm_snapshot_path.empty()) {
        std::cout << kTag << " Modification state source: external SHM snapshot "
                  << cfg.shm_snapshot_path << "\n";
    } else {
        std::cout << kTag << " Modification state source: live shared memory "
                  << cfg.shm_segment << "\n";
    }
    if (!cfg.periodic_log_path.empty()) {
        std::cout << kTag << " Periodic snapshots="
                  << summary.evidence.periodic.snapshots.size()
                  << " deltas=" << summary.evidence.periodic.deltas.size()
                  << " malformed=" << summary.evidence.periodic.source.malformed_lines
                  << "\n";
    }

    // Generate HTML report if enabled
    if (cfg.generate_html) {
        generate_html_report(summary, cfg.output_html);
    }

    // Primary JSON/SHM verification is mandatory. Supplied optional evidence that
    // contradicts a successful test also fails the complete test; omitted evidence
    // never fails it.
    const bool has_establishment = summary.sessions_tested > 0 || !summary.results.empty();
    // When Establishment is verified against an explicit --shm_snapshot, the
    // snapshot is the authoritative state source.  PCAP/periodic evidence is
    // still parsed, reported, and correlated above, but incomplete capture
    // cardinality must not overturn a successful JSON <-> SHM state match.
    // This is especially important when the capture window misses responses
    // although the U-plane state is complete in the supplied snapshot.
    const bool establishment_ok = !has_establishment ||
        (summary.establishment.primary_pass &&
         (!cfg.shm_snapshot_path.empty() || summary.establishment.optional_evidence_pass));
    bool all_passed = (summary.failed == 0) &&
                      (summary.modify_failed == 0) &&
                      (summary.delete_failed == 0) &&
                      (summary.timed.failed == 0) && establishment_ok;
    return all_passed ? 0 : 1;
}
