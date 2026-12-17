## Route53Provider provider for octoDNS

An [octoDNS](https://github.com/octodns/octodns/) provider that targets [Route53](https://aws.amazon.com/route53/).

### Installation

#### Command line

```
pip install octodns-route53
```

#### requirements.txt/setup.py

Pinning specific versions or SHAs is recommended to avoid unplanned upgrades.

##### Versions

```
# Start with the latest versions and don't just copy what's here
octodns==0.9.14
octodns-route53==0.0.1
```

##### SHAs

```
# Start with the latest/specific versions and don't just copy what's here
-e git+https://git@github.com/octodns/octodns.git@9da19749e28f68407a1c246dfdf65663cdc1c422#egg=octodns
-e git+https://git@github.com/octodns/octodns-route53.git@ec9661f8b335241ae4746eea467a8509205e6a30#egg=octodns_route53
```

### Configuration

#### Route53 Provider

```yaml
providers:
  route53:
    class: octodns_route53.Route53Provider
    # The AWS access key id
    access_key_id: env/AWS_ACCESS_KEY_ID
    # The AWS secret access key
    secret_access_key: env/AWS_SECRET_ACCESS_KEY
    # The AWS session token (optional)
    # Only needed if using temporary security credentials
    #session_token: env/AWS_SESSION_TOKEN
    # The AWS profile name (optional)
    #profile:
    # Optionally restrict hosted zone lookup to only private or public zones.
    # If zone creation is required and this option is set, zones will be created as private.
    # Set to true to only use private zones, false for public zones, or omit for no restriction.
    #private: False
    # Optionally restrict hosted zone lookup to zones associated with a specific VPC.
    # When specified, only zones associated with this VPC will be managed.
    # Zone creation will automatically create private zones with this VPC association.
    # Implies private=true (VPC-associated zones are always private).
    # Cannot be used with private=false.
    # Requires vpc_region to be specified.
    #vpc_id: vpc-12345678
    # The region of the VPC specified in vpc_id.
    # Required when vpc_id is specified.
    #vpc_region: us-east-1
    # What to do when a zone is associated with multiple VPCs.
    # Changes to such zones affect DNS in ALL associated VPCs.
    # Options:
    #   - "error" (default): Log error and skip the zone
    #   - "warn": Log warning but proceed with the zone
    #   - "ignore": Silently proceed
    # Only applies when vpc_id is specified.
    #vpc_multi_action: error
    # ARN of the customer managed KMS key octoDNS uses when it has to create a
    # key-signing key for DNSSEC, see the DNSSEC section below. Not needed if
    # the zone already has an active key-signing key.
    #dnssec_kms_key_arn: arn:aws:kms:us-east-1:123456789012:key/abcd1234-...
    # The name of the key-signing key octoDNS creates or reactivates, 3-128
    # letters, digits and underscores.
    #dnssec_ksk_name: octodns
```

Alternatively, you may leave out access_key_id, secret_access_key and session_token.  This will result in boto3 deciding authentication dynamically.

In general the account used will need full permissions on Route53.

#### Ec2Souce

```yaml
providers:
  ec2:
    class: octodns_route53.Ec2Source
    # auth options are the same as Route53Provider
    access_key_id: env/AWS_ACCESS_KEY_ID
    secret_access_key: env/AWS_SECRET_ACCESS_KEY
    # The region in which to look for EC2 instances, required.
    region: us-east-1
    # Prefix for tag keys containing fqdn(s)
    #tag_prefix: octodns
    # String to append to all names and tag values
    #append_to_names: mydomain.com.
    #ttl: 3600
```

In general the account used will need read permissions on EC2 instances.

Records are driven off of the tags attached to the EC2 instances. The "Name" tag and any tags starting with `tag_prefix` are considered.

The value of the tag should be one or more fqdns separated by a `/` character. You can append a string to the name and all tag values with `append_to_names`.

When a zone is being populated any fqdns matching the zone name will result in records. When the instance has a private IPv4 address an A record will be created. When the instance has an IPv6 address a AAAA record will be created.

When the zone is a sub-zone of in-addr.arpa. PTR records will be created for private IPv4 addresses that match the zone. The value(s) will be the fqdn(s) associated with that private IPv4 address.

When the zone is a sub-zone of ip6.arpa. PTR records will be created for IPv6 addresses that match the zone. The value(s) will be the fqdn(s) associated with that IPv6 address.

#### ElbSouce

```yaml
providers:
  elb:
    class: octodns_route53.ElbSource
    # auth options are the same as Route53Provider
    access_key_id: env/AWS_ACCESS_KEY_ID
    secret_access_key: env/AWS_SECRET_ACCESS_KEY
    # The region in which to look for ELB instances, required.
    region: us-east-1
    # Prefix for tag keys containing fqdn(s)
    #tag_prefix: octodns
    # String to append to all names and tag values
    #append_to_names: mydomain.com.
    #ttl: 3600
```

In general the account used will need read permissions on ELB instances and tags.

Records are driven off of the ELB name and the tags attached to the ELB instances. Any tag with `tag_prefix` is considered.

The value of the tag should be one or more fqdns separated by a `/` character. You can append a string to the name and all tag values with `append_to_names`.

When a zone is being populated any fqdns matching the zone name will result in records CNAME records with the target value being the DNSName of the ELB instance.

#### Example Tags for EC2/ELB

```yaml
# This will result in an ALIAS record for example.com. -> DNSName
octodns: example.com.

# This will result in a CNAME record for foo.example.com. -> DNSName
octodns: foo.example.com.

# This will result in CNAME records for foo.example.com. and bar.other.com.
# -> DNSName
octodns: foo.example.com./bar.other.com.

# Tags are limited to 255 characters so in order to support long and/or
# numerous fqdns tags prefixed with `tag_prefix` are considered. It is also
# acceptable to add multiple tags rather than separating things with `/`
octodns-1: foo.example.com.
octodns-2: bar.other.com.
```

#### Processors

Ignores AWS ACM validation CNAME records.

```yaml
processors:
    awsacm:
    class: octodns_route53.processor.AwsAcmMangingProcessor

...

zones:
    something.com.:
    ...
    processors:
    - awsacm
    ...
```

### Support Information

#### Records

A, AAAA, CAA, CNAME, DS, MX, NAPTR, NS, PTR, SPF, SRV, TXT

#### Root NS Records

Route53Provider supports full root NS record management.

#### Dynamic

Route53Provider supports dynamic records, CNAME health checks don't support a Host header.

#### DNSSEC

> [!NOTE]
> This is a prototype and needs a version of octoDNS core with DNSSEC support, which hasn't been released yet.

Route53Provider can turn DNSSEC signing on and off for public hosted zones from the zone level `dnssec` config, and reports the zone's key-signing keys (KSKs), including their DS records. See octoDNS core's DNSSEC documentation for the zone config.

```yaml
providers:
  route53:
    class: octodns_route53.Route53Provider
    dnssec_kms_key_arn: arn:aws:kms:us-east-1:123456789012:key/abcd1234-...
    dnssec_ksk_name: octodns

zones:
  example.com.:
    dnssec:
      enabled: true
    sources:
      - config
    targets:
      - route53
```

Route53 signs with a customer managed KMS key, which octoDNS never creates. It must be an asymmetric `ECC_NIST_P256` key with `SIGN_VERIFY` usage in `us-east-1`, and its key policy must allow `dnssec-route53.amazonaws.com` to call `kms:DescribeKey`, `kms:GetPublicKey`, `kms:Sign` and `kms:CreateGrant` (with `kms:GrantIsForAWSResource` set to `true`). AWS recommends adding `aws:SourceAccount` and `aws:SourceArn` conditions to that key policy statement. Keys use algorithm 13 (ECDSA P-256), the DS digest type is 2 (SHA-256).

* When `dnssec.enabled` is `true` and the zone isn't signed, octoDNS makes sure the zone has an active KSK and then enables signing. If there's no active KSK, the one named `dnssec_ksk_name` is activated if it exists, in any status but `DELETING`, otherwise one with that name is created using `dnssec_kms_key_arn`. A named KSK that's `DELETING` with no active KSK is an error, wait for it to finish or use another name. When planning an enable, without a `dnssec_kms_key_arn` and a usable KSK, an active one or one named `dnssec_ksk_name` that isn't `DELETING`, planning fails. Zones that are already signed plan no enable, so they aren't affected. A KSK that was just created or activated may not be ready for signing yet. Then Route53 refuses to enable it, a warning is logged and signing stays off until the next sync, which enables it using that KSK.
* When `dnssec.enabled` is `false` and the zone is signed, octoDNS disables signing. KSKs are left as they are, neither deactivated nor deleted, so enabling signing again reuses the same KSK and DS. Route53 refuses to disable signing while it sees the zone's DS record at the parent. Remove the DS there, wait for its TTL to expire and sync again. octoDNS can't ask a parent to drop a DS, so DS withdrawal isn't supported.
* After enabling, the zone's DS records are logged for publishing at the parent. Route53 may still report `NOT_SIGNING` right after enabling, then no DS is logged yet. Run `octodns-dnssec` later to get the DS to publish.
* Private hosted zones can't be signed, `dnssec.enabled: true` is treated as unsupported for them, whether they're known to be private from `private: true` or `vpc_id`, or found to be private among the zones Route53 returns. They're reported as not signing and have no keys.
* The zone signing key is managed by Route53 and isn't reported. `octodns-dnssec --verify` accepts that, noting that the provider doesn't report its zone signing keys. A served KSK that isn't reported is still a warning.

Route53's signing status is reported as the zone's state:

| ServeSignature | signing | in progress |
|---|---|---|
| `SIGNING` | yes | no |
| `NOT_SIGNING` | no | no |
| `DELETING` | yes | yes |
| `ACTION_NEEDED` | yes | no |
| `INTERNAL_FAILURE` | unknown | no |
| anything else | unknown | yes |

Keys are only reported while the zone is `SIGNING`, `ACTION_NEEDED` or `DELETING`. A `NOT_SIGNING` zone has none, and neither does one in `INTERNAL_FAILURE` or a status that isn't recognized, since what's being served can't be told. KSKs without a DNSKEY yet are left out. A KSK's state comes from the zone's status and its own `Status`:

| Zone ServeSignature | KSK Status | Key state |
|---|---|---|
| `DELETING` | any | `retired` |
| `SIGNING` or `ACTION_NEEDED` | `ACTIVE` | `active` |
| `SIGNING` or `ACTION_NEEDED` | `INACTIVE`, `DELETING` or any other | `retired` |
| `SIGNING` or `ACTION_NEEDED` | `ACTION_NEEDED`, `INTERNAL_FAILURE` | none |

`INACTIVE` is reported as `retired` because Route53 can't tell a pre-published key from a leftover one. A KSK that needs attention has no state, it's expected to stay in the DNSKEY set. `octodns-dnssec --verify` warns if the nameservers don't serve it.

#### Provider Specific Types

`Route53Provider/ALIAS` adds support for the Route53 specific symlink style alias records.

```yaml
# "symlink" to another record in the same zone
alias:
    type: Route53Provider/ALIAS
    values:
    # ALIAS for the zone APEX A record
    - type: A
    # ALIAS for www.whatever.com. AAAA
    - evaluate-target-health: false
      # same-zone aliases omit the zone name
      name: www
      type: AAAA
# "symlink" to a AWS service
alb:
    type: Route53Provider/ALIAS
    value:
        # default for evaluate-target-health is False
        evaluate-target-health: true
        # hosted-zone-id should only be used when pointing to service endpoints
        hosted-zone-id: Z42SXDOTRQ7X7K
        name: dualstack.octodns-testing-1165866977.us-east-1.elb.amazonaws.com.
        type: A
```

#### Health Check Options

See https://github.com/octodns/octodns/blob/master/docs/dynamic_records.md#health-checks for information on health checking for dynamic records. Route53Provider supports the following options:

| Key  | Description | Default |
|--|--|--|
| failure_threshold | Failure threshold before state change, 1-10 | 6 |
| measure_latency | Show latency in AWS console | true |
| request_interval | Healthcheck interval [10\|30] seconds | 10 |

```yaml
---
  octodns:
    healthcheck:
      host: my-host-name
      path: /dns-health-check
      port: 443
      protocol: HTTPS
    route53:
      healthcheck:
        failure_threshold: 3
        measure_latency: false
        request_interval: 30
```

### Development

See the [/script/](/script/) directory for some tools to help with the development process. They generally follow the [Script to rule them all](https://github.com/github/scripts-to-rule-them-all) pattern. Most useful is `./script/bootstrap` which will create a venv and install both the runtime and development related requirements. It will also hook up a pre-commit hook that covers most of what's run by CI.
