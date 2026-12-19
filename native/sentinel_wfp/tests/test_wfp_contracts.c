#include "wfp_callout_protocol.h"

#include <assert.h>
#include <stddef.h>
#include <stdio.h>

static void test_abi_layout(void) {
    assert(sizeof(SentinelWfpConnectEvent) == 48u);
    assert(sizeof(SentinelWfpIndicatorRule) == 16u);
    assert(sizeof(SentinelWfpPolicyConfig) == 24u);
    assert(sizeof(SentinelWfpMetrics) == 48u);
}

static void test_audit_default_and_policy_bounds(void) {
    SentinelWfpRuleTable table;
    SentinelWfpMetrics metrics;
    SentinelWfpPolicyConfig bad_rollback;
    SentinelWfpPolicyConfig bad_timeout;
    SentinelWfpPolicyConfig enforce_cfg;
    SentinelWfpIndicatorRule rule_port;
    SentinelWfpConnectEvent evt;
    uint32_t matched_rule = 0u;
    SentinelWfpAction act;

    sentinel_wfp_state_init(&table, &metrics);
    assert(metrics.active_mode == SENTINEL_WFP_MODE_AUDIT);
    assert(metrics.active_policy_version == 1u);

    rule_port.match_type = SENTINEL_WFP_MATCH_PORT;
    rule_port.ipv4_be = 0u;
    rule_port.port = 4444u;
    rule_port.enabled = 1u;
    rule_port.rule_id = 101u;
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_port) == 1);
    assert(metrics.rule_count == 1u);

    evt.magic = SENTINEL_WFP_PROTO_MAGIC;
    evt.protocol_version = SENTINEL_WFP_PROTO_VERSION;
    evt.timestamp_utc_ns = 1000000ULL;
    evt.create_time_100ns = 900000ULL;
    evt.process_id = 4242u;
    evt.remote_ipv4_be = 0xC0A80164u;
    evt.remote_port = 4444u;
    evt.protocol = 6u;
    evt.direction_outbound = 1u;
    evt.flags = 0u;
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
    assert(table.count == 0u); /* Version change invalidates prior rule table */

    bad_rollback = enforce_cfg;
    bad_rollback.policy_version = 1u;
    assert(sentinel_wfp_apply_policy(&table, &metrics, &bad_rollback) == 0);

    bad_timeout = enforce_cfg;
    bad_timeout.policy_version = 3u;
    bad_timeout.service_timeout_ms = 999u;
    assert(sentinel_wfp_apply_policy(&table, &metrics, &bad_timeout) == 0);

    /* Re-populate rule after epoch upgrade and confirm controlled block */
    assert(sentinel_wfp_add_rule(&table, &metrics, &rule_port) == 1);
    act = sentinel_wfp_classify_connect(&table, &metrics, &evt, &matched_rule);
    assert(act == SENTINEL_WFP_ACTION_BLOCK);
    assert(matched_rule == 101u);
    assert(metrics.blocked_connections == 1u);

    /* Clean traffic remains permitted even in controlled block mode */
    evt.remote_port = 443u;
    matched_rule = 999u;
    act = sentinel_wfp_classify_connect(&table, &metrics, &evt, &matched_rule);
    assert(act == SENTINEL_WFP_ACTION_PERMIT);
    assert(matched_rule == 0u);
}

int main(void) {
    test_abi_layout();
    test_audit_default_and_policy_bounds();
    puts("All native sentinel_wfp contract tests passed.");
    return 0;
}
