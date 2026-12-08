# Prowler cis_4.0_aws scan: before

**Pass rate: 49.5%** (45 pass, 46 fail)

| Severity | Failing check | Resources |
|---|---|---|
| critical | `iam_aws_attached_policy_no_administrative_privileges` | 1 |
| critical | `iam_root_hardware_mfa_enabled` | 1 |
| high | `ec2_ebs_volume_encryption` | 1 |
| high | `ec2_instance_imdsv2_enabled` | 1 |
| high | `ec2_networkacl_allow_ingress_any_port` | 1 |
| high | `ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22` | 1 |
| high | `iam_avoid_root_usage` | 1 |
| high | `s3_account_level_public_access_blocks` | 1 |
| low | `iam_policy_attached_only_to_group_or_roles` | 5 |
| medium | `s3_bucket_no_mfa_delete` | 3 |
| low | `accessanalyzer_enabled` | 1 |
| medium | `cloudtrail_kms_encryption_enabled` | 1 |
| medium | `cloudtrail_logs_s3_bucket_access_logging_enabled` | 1 |
| low | `cloudtrail_s3_dataevents_read_enabled` | 1 |
| low | `cloudtrail_s3_dataevents_write_enabled` | 1 |
| medium | `cloudwatch_changes_to_network_acls_alarm_configured` | 1 |
| medium | `cloudwatch_changes_to_network_gateways_alarm_configured` | 1 |
| medium | `cloudwatch_changes_to_network_route_tables_alarm_configured` | 1 |
| medium | `cloudwatch_changes_to_vpcs_alarm_configured` | 1 |
| medium | `cloudwatch_log_metric_filter_and_alarm_for_aws_config_configuration_changes_enabled` | 1 |
| medium | `cloudwatch_log_metric_filter_and_alarm_for_cloudtrail_configuration_changes_enabled` | 1 |
| medium | `cloudwatch_log_metric_filter_authentication_failures` | 1 |
| medium | `cloudwatch_log_metric_filter_aws_organizations_changes` | 1 |
| medium | `cloudwatch_log_metric_filter_disable_or_scheduled_deletion_of_kms_cmk` | 1 |
| medium | `cloudwatch_log_metric_filter_for_s3_bucket_policy_changes` | 1 |
| medium | `cloudwatch_log_metric_filter_policy_changes` | 1 |
| medium | `cloudwatch_log_metric_filter_root_usage` | 1 |
| medium | `cloudwatch_log_metric_filter_security_group_changes` | 1 |
| medium | `cloudwatch_log_metric_filter_sign_in_without_mfa` | 1 |
| medium | `cloudwatch_log_metric_filter_unauthorized_api_calls` | 1 |
| medium | `config_recorder_all_regions_enabled` | 1 |
| medium | `ec2_networkacl_allow_ingress_tcp_port_22` | 1 |
| medium | `ec2_networkacl_allow_ingress_tcp_port_3389` | 1 |
| low | `iam_check_saml_providers_sts` | 1 |
| medium | `iam_password_policy_minimum_length_14` | 1 |
| medium | `iam_password_policy_reuse_24` | 1 |
| low | `iam_support_role_created` | 1 |
| medium | `iam_user_accesskey_unused` | 1 |
| medium | `iam_user_console_access_unused` | 1 |
| medium | `s3_bucket_secure_transport_policy` | 1 |
