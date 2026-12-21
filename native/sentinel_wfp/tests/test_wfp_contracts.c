#include "wfp_callout_protocol.h"

#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static void test_abi_layout(void) {
    assert(sizeof(SentinelWfpConnectEvent) == 72u);
    assert(offsetof(SentinelWfpConnectEvent, remote_ipv6) == 32u);
    assert(offsetof(SentinelWfpConnectEvent, remote_port) == 48u);
    assert(offsetof(SentinelWfpConnectEvent, is_ipv6) == 52u);
    assert(offsetof(SentinelWfpConnectEvent, flow_id) == 64u);
    assert(sizeof(SentinelWfpIndicatorRule) == 32u);
    assert(offsetof(SentinelWfpIndicatorRule, ipv6) == 8u);
    assert(offsetof(SentinelWfpIndicatorRule, rule_id) == 28u);
    assert(sizeof(SentinelWfpPolicyConfig) == 24u);
    assert(sizeof(SentinelWfpMetrics) == 56u);
    assert(offsetof(SentinelWfpMetrics, emergency_reverts) == 32u);
    assert(offsetof(SentinelWfpMetrics, active_mode) == 40u);
    assert(IOCTL_SENTINEL_WFP_SET_POLICY != IOCTL_SENTINEL_WFP_EMERGENCY_AUDIT);
    assert(IOCTL_SENTINEL_WFP_GET_METRICS != IOCTL_SENTINEL_WFP_REMOVE_RULE);
}

static void test_audit_ipv4_ipv6_and_emergency_revert(void) {
    SentinelWfpRuleTable table;
    SentinelWfpMetrics metrics;
    SentinelWfpPolicyConfig bad_rollback;
    SentinelWfpPolicyConfig bad_timeout;
    SentinelWfpPolicyConfig enforce_cfg;
    SentinelWfpIndicatorRule rule_port;
    SentinelWfpIndicatorRule rule_v4;
    SentinelWfpIndicatorRule rule_v6;
    SentinelWfpIndicatorRule rule_zero_v6;
    SentinelWfpConnectEvent evt;
    uint32_t matched_rule = 0u;
    SentinelWfpAction act;
    uint32_t i;
    const uint8_t target_v6[16] = {
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42
    };

    sentinel_wfp_state_init(&table, &metrics);
    assert(metrics.active_mode == SENTINEL_WFP_MODE_AUDIT);
    assert(metrics.active_policy_version == 1u);
    assert(metrics.emergency_reverts == 0u);

    memset(&rule_port, 0, sizeof(rule_port));
    rule_port.match_type = SENTINEL_WFP_MATCH_PORT;
    rule_port.port = 4444u;
    rule_port.enabled = 1u;
    rule_port.rule_id = 101u;
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_port) == 1);

    memset(&rule_v4, 0, sizeof(rule_v4));
    rule_v4.match_type = SENTINEL_WFP_MATCH_IPV4;
    rule_v4.ipv4_be = 0xC633642Au; /* 198.51.100.42 */
    rule_v4.enabled = 1u;
    rule_v4.rule_id = 202u;
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_v4) == 1);

    memset(&rule_zero_v6, 0, sizeof(rule_zero_v6));
    rule_zero_v6.match_type = SENTINEL_WFP_MATCH_IPV6;
    rule_zero_v6.enabled = 1u;
    rule_zero_v6.rule_id = 300u;
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_zero_v6) == 0);

    memset(&rule_v6, 0, sizeof(rule_v6));
    rule_v6.match_type = SENTINEL_WFP_MATCH_IPV6;
    memcpy(rule_v6.ipv6, target_v6, sizeof(target_v6));
    rule_v6.enabled = 1u;
    rule_v6.rule_id = 303u;
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_v6) == 1);
    assert(metrics.rule_count == 3u);

    memset(&evt, 0, sizeof(evt));
    evt.magic = SENTINEL_WFP_PROTO_MAGIC;
    evt.protocol_version = SENTINEL_WFP_PROTO_VERSION;
    evt.timestamp_utc_ns = 1000000ULL;
    evt.create_time_100ns = 900000ULL;
    evt.process_id = 4242u;
    evt.remote_ipv4_be = 0xC0A80164u;
    evt.remote_port = 4444u;
    evt.protocol = 6u;
    evt.direction_outbound = 1u;
    evt.flow_id = 7u;

    /* Audit mode with disconnected service fails open and increments timeout_permits */
    act = sentinel_wfp_classify_connect(&table, &metrics, &evt, &matched_rule);
    assert(act == SENTINEL_WFP_ACTION_PERMIT);
    assert(metrics.timeout_permits == 1u);

    /* Audit mode with connected service returns AUDIT_ALERT without blocking */
    metrics.service_connected = 1u;
    act = sentinel_wfp_classify_connect(&table, &metrics, &evt, &matched_rule);
    assert(act == SENTINEL_WFP_ACTION_AUDIT_ALERT);
    assert(matched_rule == 101u);
    assert(metrics.blocked_connections == 0u);

    /* Reject policy version rollback and out-of-range deadline */
    enforce_cfg.magic = SENTINEL_WFP_POLICY_CFG_MAGIC;
    enforce_cfg.protocol_version = SENTINEL_WFP_PROTO_VERSION;
    enforce_cfg.policy_version = 2u;
    enforce_cfg.mode = SENTINEL_WFP_MODE_CONTROLLED_BLOCK;
    enforce_cfg.service_timeout_ms = 50u;
    enforce_cfg.reserved = 0u;
    assert(sentinel_wfp_apply_policy(&table, &metrics, &enforce_cfg) == 1);
    assert(table.count == 0u);

    bad_rollback = enforce_cfg;
    bad_rollback.policy_version = 1u;
    assert(sentinel_wfp_apply_policy(&table, &metrics, &bad_rollback) == 0);

    bad_timeout = enforce_cfg;
    bad_timeout.policy_version = 3u;
    bad_timeout.service_timeout_ms = 999u;
    assert(sentinel_wfp_apply_policy(&table, &metrics, &bad_timeout) == 0);

    /* Re-populate rules after epoch upgrade */
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_port) == 1);
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_v4) == 1);
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_v6) == 1);
    assert(metrics.rule_count == 3u);

    /* Confirm controlled block on port, IPv4, and IPv6 */
    act = sentinel_wfp_classify_connect(&table, &metrics, &evt, &matched_rule);
    assert(act == SENTINEL_WFP_ACTION_BLOCK);
    assert(matched_rule == 101u);

    evt.remote_port = 443u;
    evt.remote_ipv4_be = 0xC633642Au;
    act = sentinel_wfp_classify_connect(&table, &metrics, &evt, &matched_rule);
    assert(act == SENTINEL_WFP_ACTION_BLOCK);
    assert(matched_rule == 202u);

    evt.is_ipv6 = 1u;
    evt.remote_ipv4_be = 0u;
    memcpy(evt.remote_ipv6, target_v6, sizeof(target_v6));
    act = sentinel_wfp_classify_connect(&table, &metrics, &evt, &matched_rule);
    assert(act == SENTINEL_WFP_ACTION_BLOCK);
    assert(matched_rule == 303u);
    assert(metrics.blocked_connections == 3u);

    /* Rule removal clears IPv6 match deterministically */
    assert(sentinel_wfp_remove_rule(&table, &metrics, 303u) == 1);
    assert(sentinel_wfp_remove_rule(&table, &metrics, 303u) == 0);
    assert(metrics.rule_count == 2u);
    act = sentinel_wfp_classify_connect(&table, &metrics, &evt, &matched_rule);
    assert(act == SENTINEL_WFP_ACTION_PERMIT);
    assert(matched_rule == 0u);

    /* Emergency revert returns driver strictly to audit mode and bumps version */
    assert(sentinel_wfp_emergency_revert_audit(&metrics) == 1);
    assert(metrics.active_mode == SENTINEL_WFP_MODE_AUDIT);
    assert(metrics.emergency_reverts == 1u);
    assert(metrics.active_policy_version == 3u);

    evt.is_ipv6 = 0u;
    evt.remote_ipv4_be = 0xC633642Au;
    act = sentinel_wfp_classify_connect(&table, &metrics, &evt, &matched_rule);
    assert(act == SENTINEL_WFP_ACTION_AUDIT_ALERT);
    assert(matched_rule == 202u);
    assert(metrics.blocked_connections == 3u);

    /* Verify max rule table bound enforcement */
    sentinel_wfp_state_init(&table, &metrics);
    for (i = 1u; i <= SENTINEL_WFP_MAX_RULES; ++i) {
        SentinelWfpIndicatorRule r;
        memset(&r, 0, sizeof(r));
        r.match_type = SENTINEL_WFP_MATCH_PORT;
        r.port = (uint16_t)(1000u + i);
        r.enabled = 1u;
        r.rule_id = i;
        assert(sentinel_wfp_add_rule(&table, &metrics, &r) == 1);
    }
    rule_port.rule_id = 9999u;
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_port) == 0);
}

int main(void) {
    test_abi_layout();
    test_audit_ipv4_ipv6_and_emergency_revert();
    puts("All native sentinel_wfp contract tests passed.");
    return 0;
}
