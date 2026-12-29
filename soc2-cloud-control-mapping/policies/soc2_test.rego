package soc2

import rego.v1

test_secure_configuration_passes if {
    result := deny with input as {
        "s3": {
            "public_access_blocked": true,
            "encryption_enabled": true,
            "https_only": true
        }
    }
    count(result) == 0
}

test_public_access_violation_detected if {
    result := deny with input as {
        "s3": {
            "public_access_blocked": false,
            "encryption_enabled": true,
            "https_only": true
        }
    }
    "S3 public access must be blocked" in result
}

test_encryption_violation_detected if {
    result := deny with input as {
        "s3": {
            "public_access_blocked": true,
            "encryption_enabled": false,
            "https_only": true
        }
    }
    "S3 encryption must be enabled" in result
}

test_https_violation_detected if {
    result := deny with input as {
        "s3": {
            "public_access_blocked": true,
            "encryption_enabled": true,
            "https_only": false
        }
    }
    "S3 HTTPS-only access must be enforced" in result
}

test_cloudtrail_logging_violation_detected if {
    result := deny with input as {
        "s3": {
            "public_access_blocked": true,
            "encryption_enabled": true,
            "https_only": true
        },
        "cloudtrail": {
            "logging_enabled": false,
            "multi_region": true
        }
    }
    "CloudTrail logging must be enabled" in result
}

test_cloudtrail_multi_region_violation_detected if {
    result := deny with input as {
        "s3": {
            "public_access_blocked": true,
            "encryption_enabled": true,
            "https_only": true
        },
        "cloudtrail": {
            "logging_enabled": true,
            "multi_region": false
        }
    }
    "CloudTrail must be configured for multiple regions" in result
}