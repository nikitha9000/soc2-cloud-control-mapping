
package soc2

import rego.v1

# S3 security controls

deny contains msg if {
    input.s3.public_access_blocked != true
    msg := "S3 public access must be blocked"
}

deny contains msg if {
    input.s3.encryption_enabled != true
    msg := "S3 encryption must be enabled"
}

deny contains msg if {
    input.s3.https_only != true
    msg := "S3 HTTPS-only access must be enforced"
}

# CloudTrail audit logging controls

deny contains msg if {
    input.cloudtrail.logging_enabled != true
    msg := "CloudTrail logging must be enabled"
}

deny contains msg if {
    input.cloudtrail.multi_region != true
    msg := "CloudTrail must be configured for multiple regions"
}
