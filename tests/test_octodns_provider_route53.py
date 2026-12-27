#
#
#
from unittest import TestCase, skipIf
from unittest.mock import Mock, call, patch

from botocore.exceptions import ClientError
from botocore.stub import ANY, Stubber

from octodns.provider import SupportsException
from octodns.provider.base import BaseProvider
from octodns.provider.plan import Plan
from octodns.record import Create, Delete, Record, Update
from octodns.zone import Zone

from octodns_route53 import Route53Provider, Route53ProviderException
from octodns_route53.processor import AwsAcmMangingProcessor
from octodns_route53.provider import (
    _healthcheck_ref_prefix,
    _mod_keyer,
    _octal_replace,
    _Route53Alias,
    _Route53DynamicSubnetRule,
    _Route53DynamicValue,
    _Route53Record,
)
from octodns_route53.record import Route53AliasRecord, _Route53AliasValue

try:
    from octodns_route53.record import _Route53AliasValueValidator

    _route53_alias_validator = _Route53AliasValueValidator(
        'route53-alias-value'
    )

    def _validate_alias(data):
        return _route53_alias_validator.validate(
            _Route53AliasValue, data, Route53AliasRecord._type
        )

except ImportError:

    def _validate_alias(data):
        return _Route53AliasValue.validate(data, Route53AliasRecord._type)


# Released octoDNS core doesn't have DNSSEC support yet
octodns_supports_dnssec = hasattr(BaseProvider, '_dnssec_state')


class SimpleProvider(object):
    SUPPORTS_GEO = False
    SUPPORTS_DYNAMIC = False
    id = 'test'

    def __init__(self, id='test'):
        pass

    def populate(self, zone, source=False, lenient=False):
        pass

    def supports(self, record):
        return True

    def __repr__(self):
        return self.__class__.__name__


class DummyR53Record(object):
    def __init__(self, health_check_id):
        self.health_check_id = health_check_id


class TestOctalReplace(TestCase):
    def test_basic(self):
        for expected, s in (
            ('', ''),
            ('abc', 'abc'),
            ('123', '123'),
            ('abc123', 'abc123'),
            ('*', '\\052'),
            ('abc*', 'abc\\052'),
            ('*abc', '\\052abc'),
            ('123*', '123\\052'),
            ('*123', '\\052123'),
            ('**', '\\052\\052'),
        ):
            self.assertEqual(expected, _octal_replace(s))


class TestHealthCheckRefPrefix(TestCase):
    def test_basic(self):
        for s in [
            'test.com',
            'this.is.a.very.longggggggg.record.for.testing.purposes.com',
        ]:
            self.assertLessEqual(
                len(
                    _healthcheck_ref_prefix(
                        Route53Provider.HEALTH_CHECK_VERSION, "CNAME", s
                    )
                ),
                (64 - 13),
            )

        for expected, s in (
            ('', ''),
            ('test.com', 'test.com'),
            (
                'just.enough.to.leave.fqdn.there.test.com',
                'just.enough.to.leave.fqdn.there.test.com',
            ),
            (
                '1195893dcaf4af70915e',
                'just.enough.not.leave.fqdn.there.test.com',
            ),
            (
                '008ffbe028b7fe7d8b16',
                '0001:CNAME:this.is.a.very.longggggggg.'
                'record.for.testing.purposes.com',
            ),
        ):
            self.assertEqual(
                f"{Route53Provider.HEALTH_CHECK_VERSION}:CNAME:{expected}",
                _healthcheck_ref_prefix(
                    Route53Provider.HEALTH_CHECK_VERSION, "CNAME", s
                ),
            )


dynamic_rrsets = [
    {
        'Name': '_octodns-default-pool.unit.tests.',
        'ResourceRecords': [{'Value': '1.1.2.1'}, {'Value': '1.1.2.2'}],
        'TTL': 60,
        'Type': 'A',
    },
    {
        'HealthCheckId': '76',
        'Name': '_octodns-ap-southeast-1-value.unit.tests.',
        'ResourceRecords': [{'Value': '1.4.1.1'}],
        'SetIdentifier': 'ap-southeast-1-000',
        'TTL': 60,
        'Type': 'A',
        'Weight': 2,
    },
    {
        'Name': '_octodns-ap-southeast-1-value.unit.tests.',
        'ResourceRecords': [{'Value': '1.4.1.2'}],
        'SetIdentifier': 'ap-southeast-1-001',
        'TTL': 60,
        'Type': 'A',
        'Weight': 2,
    },
    {
        'HealthCheckId': 'ab',
        'Name': '_octodns-eu-central-1-value.unit.tests.',
        'ResourceRecords': [{'Value': '1.3.1.1'}],
        'SetIdentifier': 'eu-central-1-000',
        'TTL': 60,
        'Type': 'A',
        'Weight': 1,
    },
    {
        'HealthCheckId': '1e',
        'Name': '_octodns-eu-central-1-value.unit.tests.',
        'ResourceRecords': [{'Value': '1.3.1.2'}],
        'SetIdentifier': 'eu-central-1-001',
        'TTL': 60,
        'Type': 'A',
        'Weight': 1,
    },
    {
        'HealthCheckId': '2a',
        'Name': '_octodns-us-east-1-value.unit.tests.',
        'ResourceRecords': [{'Value': '1.5.1.1'}],
        'SetIdentifier': 'us-east-1-000',
        'TTL': 60,
        'Type': 'A',
        'Weight': 1,
    },
    {
        'HealthCheckId': '61',
        'Name': '_octodns-us-east-1-value.unit.tests.',
        'ResourceRecords': [{'Value': '1.5.1.2'}],
        'SetIdentifier': 'us-east-1-001',
        'TTL': 60,
        'Type': 'A',
        'Weight': 1,
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-default-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'SECONDARY',
        'Name': '_octodns-us-east-1-pool.unit.tests.',
        'SetIdentifier': 'us-east-1-Secondary-default',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-us-east-1-value.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'PRIMARY',
        'Name': '_octodns-us-east-1-pool.unit.tests.',
        'SetIdentifier': 'us-east-1-Primary',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-us-east-1-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'SECONDARY',
        'Name': '_octodns-eu-central-1-pool.unit.tests.',
        'SetIdentifier': 'eu-central-1-Secondary-default',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-eu-central-1-value.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'PRIMARY',
        'Name': '_octodns-eu-central-1-pool.unit.tests.',
        'SetIdentifier': 'eu-central-1-Primary',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-us-east-1-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'SECONDARY',
        'Name': '_octodns-ap-southeast-1-pool.unit.tests.',
        'SetIdentifier': 'ap-southeast-1-Secondary-default',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-ap-southeast-1-value.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'PRIMARY',
        'Name': '_octodns-ap-southeast-1-pool.unit.tests.',
        'SetIdentifier': 'ap-southeast-1-Primary',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-ap-southeast-1-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'GeoLocation': {'CountryCode': 'JP'},
        'Name': 'unit.tests.',
        'SetIdentifier': '1-ap-southeast-1-AS-JP',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-ap-southeast-1-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'GeoLocation': {'CountryCode': 'CN'},
        'Name': 'unit.tests.',
        'SetIdentifier': '1-ap-southeast-1-AS-CN',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-eu-central-1-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'GeoLocation': {'ContinentCode': 'NA-US-FL'},
        'Name': 'unit.tests.',
        'SetIdentifier': '2-eu-central-1-NA-US-FL',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-eu-central-1-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'GeoLocation': {'ContinentCode': 'EU'},
        'Name': 'unit.tests.',
        'SetIdentifier': '2-eu-central-1-EU',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-us-east-1-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'GeoLocation': {'CountryCode': '*'},
        'Name': 'unit.tests.',
        'SetIdentifier': '3-us-east-1-None',
        'Type': 'A',
    },
]
dynamic_health_checks = {
    '76': {'HealthCheckConfig': {'Disabled': False, 'Inverted': False}},
    'ab': {'HealthCheckConfig': {'Disabled': True, 'Inverted': True}},
}

dynamic_record_data = {
    'dynamic': {
        'pools': {
            'ap-southeast-1': {
                'fallback': 'us-east-1',
                'values': [
                    {'weight': 2, 'value': '1.4.1.1', 'status': 'obey'},
                    {'weight': 2, 'value': '1.4.1.2', 'status': 'up'},
                ],
            },
            'eu-central-1': {
                'fallback': 'us-east-1',
                'values': [
                    {'weight': 1, 'value': '1.3.1.1', 'status': 'down'},
                    {'weight': 1, 'value': '1.3.1.2', 'status': 'up'},
                ],
            },
            'us-east-1': {
                'values': [
                    {'weight': 1, 'value': '1.5.1.1', 'status': 'up'},
                    {'weight': 1, 'value': '1.5.1.2', 'status': 'up'},
                ]
            },
        },
        'rules': [
            {'geos': ['AS-CN', 'AS-JP'], 'pool': 'ap-southeast-1'},
            {'geos': ['EU', 'NA-US-FL'], 'pool': 'eu-central-1'},
            {'pool': 'us-east-1'},
        ],
    },
    'ttl': 60,
    'type': 'A',
    'values': ['1.1.2.1', '1.1.2.2'],
}


dynamic_subnet_rrsets = [
    {
        'Name': '_octodns-default-pool.unit.tests.',
        'ResourceRecords': [{'Value': '1.1.2.1'}, {'Value': '1.1.2.2'}],
        'TTL': 60,
        'Type': 'A',
    },
    {
        'Name': '_octodns-internal-value.unit.tests.',
        'ResourceRecords': [{'Value': '10.0.0.1'}],
        'SetIdentifier': 'internal-000',
        'TTL': 60,
        'Type': 'A',
        'Weight': 1,
    },
    {
        'Name': '_octodns-external-value.unit.tests.',
        'ResourceRecords': [{'Value': '2.2.2.2'}],
        'SetIdentifier': 'external-000',
        'TTL': 60,
        'Type': 'A',
        'Weight': 1,
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-default-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'SECONDARY',
        'Name': '_octodns-internal-pool.unit.tests.',
        'SetIdentifier': 'internal-Secondary-default',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-internal-value.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'PRIMARY',
        'Name': '_octodns-internal-pool.unit.tests.',
        'SetIdentifier': 'internal-Primary',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-default-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'SECONDARY',
        'Name': '_octodns-external-pool.unit.tests.',
        'SetIdentifier': 'external-Secondary-default',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-external-value.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'Failover': 'PRIMARY',
        'Name': '_octodns-external-pool.unit.tests.',
        'SetIdentifier': 'external-Primary',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-internal-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'CidrRoutingConfig': {
            'CollectionId': 'col-1234',
            'LocationName': '0d6919570ce514c0',
        },
        'Name': 'unit.tests.',
        'SetIdentifier': '0-internal-subnet',
        'Type': 'A',
    },
    {
        'AliasTarget': {
            'DNSName': '_octodns-external-pool.unit.tests.',
            'EvaluateTargetHealth': True,
            'HostedZoneId': 'Z2',
        },
        'CidrRoutingConfig': {'CollectionId': 'col-1234', 'LocationName': '*'},
        'Name': 'unit.tests.',
        'SetIdentifier': '1-external-subnet',
        'Type': 'A',
    },
]


class TestRoute53Provider(TestCase):
    expected = Zone('unit.tests.', [])
    for name, data in (
        ('simple', {'ttl': 60, 'type': 'A', 'values': ['1.2.3.4', '2.2.3.4']}),
        (
            '',
            {
                'ttl': 61,
                'type': 'A',
                'values': ['2.2.3.4', '3.2.3.4'],
                'dynamic': {
                    'pools': {
                        'AF': {'values': [{'value': '4.2.3.4'}]},
                        'NA-US': {
                            'values': [
                                {'value': '5.2.3.4'},
                                {'value': '6.2.3.4'},
                            ]
                        },
                        'NA-US-CA': {'values': [{'value': '7.2.3.4'}]},
                    },
                    'rules': [
                        {'pool': 'AF', 'geos': ['AF']},
                        {'pool': 'NA-US-CA', 'geos': ['NA-US-CA', 'NA-US-OR']},
                        {'pool': 'NA-US'},
                    ],
                },
            },
        ),
        ('cname', {'ttl': 62, 'type': 'CNAME', 'value': 'unit.tests.'}),
        (
            'txt',
            {
                'ttl': 63,
                'type': 'TXT',
                'values': ['Hello World!', 'Goodbye World?'],
            },
        ),
        (
            '',
            {
                'ttl': 64,
                'type': 'MX',
                'values': [
                    {'preference': 10, 'exchange': 'smtp-1.unit.tests.'},
                    {'preference': 20, 'exchange': 'smtp-2.unit.tests.'},
                ],
            },
        ),
        (
            'naptr',
            {
                'ttl': 65,
                'type': 'NAPTR',
                'value': {
                    'order': 10,
                    'preference': 20,
                    'flags': 'U',
                    'service': 'SIP+D2U',
                    'regexp': '!^.*$!sip:info@bar.example.com!',
                    'replacement': '.',
                },
            },
        ),
        (
            '_srv._tcp',
            {
                'ttl': 66,
                'type': 'SRV',
                'value': {
                    'priority': 10,
                    'weight': 20,
                    'port': 30,
                    'target': 'cname.unit.tests.',
                },
            },
        ),
        ('', {'ttl': 67, 'type': 'NS', 'values': ['ns1.unit.tests.']}),
        ('sub', {'ttl': 68, 'type': 'NS', 'values': ['5.2.3.4.', '6.2.3.4.']}),
        (
            '',
            {
                'ttl': 69,
                'type': 'CAA',
                'value': {
                    'flags': 0,
                    'tag': 'issue',
                    'value': 'ca.unit.tests; cansignhttpexchanges=yes',
                },
            },
        ),
        (
            'dskey',
            {
                'ttl': 70,
                'type': 'DS',
                'values': [
                    {
                        'key_tag': 60485,
                        'algorithm': 5,
                        'digest_type': 1,
                        'digest': '2BB183AF5F22588179A53B0A 98631FAD1A292118',
                    }
                ],
            },
        ),
        (
            'alias',
            {
                'ttl': 942942942,
                'type': 'Route53Provider/ALIAS',
                'values': [
                    {'name': '', 'type': 'A'},
                    {'name': 'naptr', 'type': 'NAPTR'},
                ],
            },
        ),
        (
            'alb',
            {
                'ttl': 942942942,
                'type': 'Route53Provider/ALIAS',
                'values': [
                    {
                        'evaluate-target-health': True,
                        'hosted-zone-id': 'Z35SXDOTRQ7X7K',
                        'name': 'dualstack.octodns-testing-1425816977.us-east-1.elb.'
                        'amazonaws.com.',
                        'type': 'A',
                    }
                ],
            },
        ),
    ):
        record = Record.new(expected, name, data)
        expected.add_record(record)

    caller_ref = f'{Route53Provider.HEALTH_CHECK_VERSION}:A:unit.tests.:1324'

    health_checks = [
        {
            'Id': '42',
            'CallerReference': caller_ref,
            'HealthCheckConfig': {
                'Disabled': False,
                'EnableSNI': True,
                'Inverted': False,
                'Type': 'HTTPS',
                'FullyQualifiedDomainName': 'unit.tests',
                'IPAddress': '4.2.3.4',
                'ResourcePath': '/_dns',
                'Type': 'HTTPS',
                'Port': 443,
                'MeasureLatency': True,
                'RequestInterval': 10,
                'FailureThreshold': 6,
            },
            'HealthCheckVersion': 2,
        },
        {
            'Id': 'ignored-also',
            'CallerReference': 'something-else',
            'HealthCheckConfig': {
                'Disabled': False,
                'EnableSNI': True,
                'Inverted': False,
                'Type': 'HTTPS',
                'FullyQualifiedDomainName': 'unit.tests',
                'IPAddress': '5.2.3.4',
                'ResourcePath': '/_dns',
                'Type': 'HTTPS',
                'Port': 443,
                'MeasureLatency': True,
                'RequestInterval': 10,
                'FailureThreshold': 6,
            },
            'HealthCheckVersion': 42,
        },
        {
            'Id': '43',
            'CallerReference': caller_ref,
            'HealthCheckConfig': {
                'Disabled': False,
                'EnableSNI': True,
                'Inverted': False,
                'Type': 'HTTPS',
                'FullyQualifiedDomainName': 'unit.tests',
                'IPAddress': '5.2.3.4',
                'ResourcePath': '/_dns',
                'Type': 'HTTPS',
                'Port': 443,
                'MeasureLatency': True,
                'RequestInterval': 10,
                'FailureThreshold': 6,
            },
            'HealthCheckVersion': 2,
        },
        {
            'Id': '93',
            'CallerReference': caller_ref,
            'HealthCheckConfig': {
                'Disabled': False,
                'EnableSNI': True,
                'Inverted': False,
                'Type': 'HTTPS',
                'FullyQualifiedDomainName': 'unit.tests',
                'IPAddress': '6.2.3.4',
                'ResourcePath': '/_dns',
                'Type': 'HTTPS',
                'Port': 443,
                'MeasureLatency': True,
                'RequestInterval': 10,
                'FailureThreshold': 6,
            },
            'HealthCheckVersion': 2,
        },
        {
            'Id': '44',
            'CallerReference': caller_ref,
            'HealthCheckConfig': {
                'Disabled': False,
                'EnableSNI': True,
                'Inverted': False,
                'Type': 'HTTPS',
                'FullyQualifiedDomainName': 'unit.tests',
                'IPAddress': '7.2.3.4',
                'ResourcePath': '/_dns',
                'Type': 'HTTPS',
                'Port': 443,
                'MeasureLatency': True,
                'RequestInterval': 10,
                'FailureThreshold': 6,
            },
            'HealthCheckVersion': 2,
        },
        {
            'Id': '45',
            # won't match anything based on type
            'CallerReference': caller_ref.replace(':A:', ':AAAA:'),
            'HealthCheckConfig': {
                'Disabled': False,
                'EnableSNI': True,
                'Inverted': False,
                'Type': 'HTTPS',
                'FullyQualifiedDomainName': 'unit.tests',
                'IPAddress': '7.2.3.4',
                'ResourcePath': '/_dns',
                'Type': 'HTTPS',
                'Port': 443,
                'MeasureLatency': True,
                'RequestInterval': 10,
                'FailureThreshold': 6,
            },
            'HealthCheckVersion': 2,
        },
    ]

    def _get_stubbed_provider(self):
        provider = Route53Provider('test', 'abc', '123', strict_supports=False)

        # Use the stubber
        stubber = Stubber(provider._conn)
        stubber.activate()

        return (provider, stubber)

    def _get_stubbed_delegation_set_provider(self):
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            delegation_set_id="ABCDEFG123456",
            strict_supports=False,
        )

        # Use the stubber
        stubber = Stubber(provider._conn)
        stubber.activate()

        return (provider, stubber)

    def _get_stubbed_private_provider(self):
        provider = Route53Provider(
            'test', 'abc', '123', strict_supports=False, private=True
        )

        # Use the stubber
        stubber = Stubber(provider._conn)
        stubber.activate()

        return (provider, stubber)

    def _get_stubbed_fallback_auth_provider(self):
        provider = Route53Provider('test', strict_supports=False)

        # Use the stubber
        stubber = Stubber(provider._conn)
        stubber.activate()

        return (provider, stubber)

    def _get_stubbed_get_zones_by_name_enabled_provider(self):
        provider = Route53Provider(
            'test', 'abc', '123', get_zones_by_name=True, strict_supports=False
        )

        # Use the stubber
        stubber = Stubber(provider._conn)
        stubber.activate()

        return (provider, stubber)

    def _get_stubbed_get_zones_by_name_enabled_private_provider(self):
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            get_zones_by_name=True,
            strict_supports=False,
            private=True,
        )

        # Use the stubber
        stubber = Stubber(provider._conn)
        stubber.activate()

        return (provider, stubber)

    def _get_stubbed_vpc_provider(
        self, vpc_id='vpc-12345678', vpc_multi_action='error'
    ):
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            strict_supports=False,
            vpc_id=vpc_id,
            vpc_region='us-east-1',
            vpc_multi_action=vpc_multi_action,
        )

        # Use the stubber
        stubber = Stubber(provider._conn)
        stubber.activate()

        return (provider, stubber)

    def _get_stubbed_get_zones_by_name_enabled_vpc_provider(
        self, vpc_id='vpc-12345678'
    ):
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            get_zones_by_name=True,
            strict_supports=False,
            vpc_id=vpc_id,
            vpc_region='us-east-1',
        )

        # Use the stubber
        stubber = Stubber(provider._conn)
        stubber.activate()

        return (provider, stubber)

    def test_update_r53_zones(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones = {
            'HostedZones': [
                {
                    'Id': 'z40',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                }
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response('list_hosted_zones', list_hosted_zones)

        provider.update_r53_zones("unit.tests.")
        self.assertEqual(provider._r53_zones, {'unit.tests.': 'z40'})

    def test_update_r53_zones_private(self):
        provider, stubber = self._get_stubbed_private_provider()

        list_hosted_zones = {
            'HostedZones': [
                {
                    'Id': 'z40',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                },
                {
                    'Id': 'z41',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': True},
                    'ResourceRecordSetCount': 123,
                },
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response('list_hosted_zones', list_hosted_zones)

        provider.update_r53_zones("unit.tests.")
        self.assertEqual(provider._r53_zones, {'unit.tests.': 'z41'})

    def test_vpc_id_with_private_false_raises(self):
        with self.assertRaises(Route53ProviderException) as ctx:
            Route53Provider(
                'test',
                'abc',
                '123',
                strict_supports=False,
                private=False,
                vpc_id='vpc-12345678',
                vpc_region='us-east-1',
            )
        self.assertIn(
            'vpc_id cannot be used with private=False', str(ctx.exception)
        )

    def test_vpc_id_with_delegation_set_raises(self):
        # vpc_id implies private=True, which is incompatible with delegation_set_id
        with self.assertRaises(Route53ProviderException) as ctx:
            Route53Provider(
                'test',
                'abc',
                '123',
                strict_supports=False,
                delegation_set_id='delegation-set-123',
                vpc_id='vpc-12345678',
                vpc_region='us-east-1',
            )
        self.assertIn(
            'delegation_set_id cannot be used with private zones',
            str(ctx.exception),
        )

    def test_delegation_set_with_private_raises(self):
        # delegation_set_id is incompatible with private=True
        with self.assertRaises(Route53ProviderException) as ctx:
            Route53Provider(
                'test',
                'abc',
                '123',
                strict_supports=False,
                delegation_set_id='delegation-set-123',
                private=True,
            )
        self.assertIn(
            'delegation_set_id cannot be used with private zones',
            str(ctx.exception),
        )

    def test_vpc_id_with_private_true(self):
        # Should not raise - vpc_id and private=True are compatible
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            strict_supports=False,
            private=True,
            vpc_id='vpc-12345678',
            vpc_region='us-east-1',
        )
        self.assertEqual(provider.vpc_id, 'vpc-12345678')
        self.assertEqual(provider.private, True)

    def test_vpc_id_implies_private(self):
        # vpc_id should automatically set private=True when private is not specified
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            strict_supports=False,
            vpc_id='vpc-12345678',
            vpc_region='us-east-1',
        )
        self.assertEqual(provider.vpc_id, 'vpc-12345678')
        self.assertEqual(provider.private, True)

    def test_vpc_region_explicit(self):
        # When vpc_region is explicitly provided, it should be used
        # instead of falling back to meta.region_name
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            strict_supports=False,
            vpc_id='vpc-12345678',
            vpc_region='eu-west-1',
        )
        self.assertEqual(provider.vpc_id, 'vpc-12345678')
        self.assertEqual(provider.vpc_region, 'eu-west-1')

    def test_update_r53_zones_vpc(self):
        provider, stubber = self._get_stubbed_vpc_provider()

        list_hosted_zones_by_vpc_resp = {
            'HostedZoneSummaries': [
                {
                    'HostedZoneId': 'z42',
                    'Name': 'unit.tests.',
                    'Owner': {'OwningAccount': '123456789012'},
                }
            ],
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_vpc',
            list_hosted_zones_by_vpc_resp,
            {'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'},
        )

        stubber.add_response(
            'get_hosted_zone',
            {
                'HostedZone': {
                    'Id': '/hostedzone/z42',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                },
                'VPCs': [{'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'}],
            },
            {'Id': '/hostedzone/z42'},
        )

        provider.update_r53_zones("unit.tests.")
        self.assertEqual(
            provider._r53_zones, {'unit.tests.': '/hostedzone/z42'}
        )

    def test_update_r53_zones_vpc_multiple_raises(self):
        provider, stubber = self._get_stubbed_vpc_provider()

        list_hosted_zones_by_vpc_resp = {
            'HostedZoneSummaries': [
                {
                    'HostedZoneId': 'z42',
                    'Name': 'unit.tests.',
                    'Owner': {'OwningAccount': '123456789012'},
                },
                {
                    'HostedZoneId': 'z43',
                    'Name': 'unit.tests.',
                    'Owner': {'OwningAccount': '123456789012'},
                },
            ],
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_vpc',
            list_hosted_zones_by_vpc_resp,
            {'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'},
        )

        with self.assertRaises(Route53ProviderException):
            provider.update_r53_zones("unit.tests.")

    def test_vpc_id_missing_region_raises(self):
        # vpc_region is required when vpc_id is specified
        with self.assertRaises(Route53ProviderException) as ctx:
            Route53Provider(
                'test',
                'abc',
                '123',
                strict_supports=False,
                vpc_id='vpc-12345678',
            )
        self.assertIn('vpc_region is required', str(ctx.exception))

    def test_normalize_zone_id(self):
        # Test that _normalize_zone_id adds prefix when missing
        provider = Route53Provider('test', 'abc', '123', strict_supports=False)
        # Without prefix -> adds prefix
        self.assertEqual(
            '/hostedzone/Z1234567890ABC',
            provider._normalize_zone_id('Z1234567890ABC'),
        )
        # With prefix -> unchanged
        self.assertEqual(
            '/hostedzone/Z1234567890ABC',
            provider._normalize_zone_id('/hostedzone/Z1234567890ABC'),
        )

    def test_vpc_multi_action_invalid_value_raises(self):
        with self.assertRaises(Route53ProviderException) as ctx:
            Route53Provider(
                'test',
                'abc',
                '123',
                strict_supports=False,
                vpc_id='vpc-12345678',
                vpc_region='us-east-1',
                vpc_multi_action='invalid',
            )
        self.assertIn("vpc_multi_action must be", str(ctx.exception))

    def test_vpc_multi_action_default_is_error(self):
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            strict_supports=False,
            vpc_id='vpc-12345678',
            vpc_region='us-east-1',
        )
        self.assertEqual(provider.vpc_multi_action, 'error')

    def test_get_zone_vpcs_caches_result(self):
        # Test that _get_zone_vpcs() calls API and caches result
        provider, stubber = self._get_stubbed_vpc_provider()

        stubber.add_response(
            'get_hosted_zone',
            {
                'HostedZone': {
                    'Id': '/hostedzone/z42',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                },
                'VPCs': [
                    {'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'},
                    {'VPCId': 'vpc-other', 'VPCRegion': 'us-east-1'},
                ],
            },
            {'Id': '/hostedzone/z42'},
        )

        # First call should hit API
        vpcs = provider._get_zone_vpcs('/hostedzone/z42')
        self.assertEqual(vpcs, ['vpc-12345678', 'vpc-other'])

        # Second call should use cache (no additional stub needed)
        vpcs = provider._get_zone_vpcs('/hostedzone/z42')
        self.assertEqual(vpcs, ['vpc-12345678', 'vpc-other'])

        # Verify cache is populated
        self.assertEqual(
            provider._multi_vpc_zones,
            {'/hostedzone/z42': ['vpc-12345678', 'vpc-other']},
        )

    def test_vpc_multi_action_error_raises_for_multi_vpc_zone(self):
        # Test that _apply() raises exception for multi-VPC zone with error mode
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            strict_supports=False,
            vpc_id='vpc-12345678',
            vpc_region='us-east-1',
            vpc_multi_action='error',
        )

        # Pre-populate caches
        provider._r53_zones = {'unit.tests.': '/hostedzone/z42'}
        provider._multi_vpc_zones = {
            '/hostedzone/z42': ['vpc-12345678', 'vpc-other']
        }

        # Create minimal mock plan
        plan = Mock()
        plan.desired.name = 'unit.tests.'
        plan.changes = [Mock()]

        # Should raise exception
        with self.assertRaises(Route53ProviderException) as ctx:
            provider._apply(plan)

        self.assertIn('associated with 2 VPCs', str(ctx.exception))

    def test_vpc_multi_action_warn_logs_warning_for_multi_vpc_zone(self):
        # Test that _apply() logs warning for multi-VPC zone with warn mode
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            strict_supports=False,
            vpc_id='vpc-12345678',
            vpc_region='us-east-1',
            vpc_multi_action='warn',
        )

        # Pre-populate caches
        provider._r53_zones = {'unit.tests.': '/hostedzone/z42'}
        provider._multi_vpc_zones = {
            '/hostedzone/z42': ['vpc-12345678', 'vpc-other']
        }

        # Create minimal mock plan with no changes to avoid further processing
        plan = Mock()
        plan.desired.name = 'unit.tests.'
        plan.desired.records = []
        plan.changes = []
        plan.dnssec_meta = None

        # Mock methods to avoid API calls
        with patch.object(
            provider, '_get_zone_id', return_value='/hostedzone/z42'
        ):
            with patch.object(provider, '_load_records', return_value={}):
                with patch.object(provider, '_really_apply'):
                    with patch.object(provider.log, 'warning') as mock_warn:
                        provider._apply(plan)
                        # Should have logged the multi-VPC warning
                        mock_warn.assert_called_once()
                        self.assertIn(
                            'Changes will affect all VPCs',
                            mock_warn.call_args[0][0],
                        )

    def test_vpc_single_vpc_no_warning(self):
        # Test that _apply() does not warn for single-VPC zone
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            strict_supports=False,
            vpc_id='vpc-12345678',
            vpc_region='us-east-1',
            vpc_multi_action='error',
        )

        # Pre-populate caches - single VPC
        provider._r53_zones = {'unit.tests.': '/hostedzone/z42'}
        provider._multi_vpc_zones = {'/hostedzone/z42': ['vpc-12345678']}

        # Create minimal mock plan with no changes
        plan = Mock()
        plan.desired.name = 'unit.tests.'
        plan.desired.records = []
        plan.changes = []
        plan.dnssec_meta = None

        # Mock methods to avoid API calls
        with patch.object(
            provider, '_get_zone_id', return_value='/hostedzone/z42'
        ):
            with patch.object(provider, '_load_records', return_value={}):
                with patch.object(provider, '_really_apply'):
                    with patch.object(provider.log, 'warning') as mock_warn:
                        # Should not raise and should not warn
                        provider._apply(plan)
                        mock_warn.assert_not_called()

    def test_vpc_multi_action_ignore_skips_vpc_check(self):
        # Test that _apply() skips multi-VPC check entirely with ignore mode
        # even when zone is associated with multiple VPCs
        provider = Route53Provider(
            'test',
            'abc',
            '123',
            strict_supports=False,
            vpc_id='vpc-12345678',
            vpc_region='us-east-1',
            vpc_multi_action='ignore',
        )

        # Pre-populate caches - zone IS multi-VPC
        provider._r53_zones = {'unit.tests.': '/hostedzone/z42'}
        provider._multi_vpc_zones = {
            '/hostedzone/z42': ['vpc-12345678', 'vpc-other']
        }

        plan = Mock()
        plan.desired.name = 'unit.tests.'
        plan.desired.records = []
        plan.changes = []
        plan.dnssec_meta = None

        # Mock methods to avoid API calls
        with patch.object(
            provider, '_get_zone_id', return_value='/hostedzone/z42'
        ):
            with patch.object(provider, '_load_records', return_value={}):
                with patch.object(provider, '_really_apply'):
                    with patch.object(
                        provider, '_get_zone_vpcs'
                    ) as mock_get_vpcs:
                        # Should not raise despite multi-VPC zone
                        provider._apply(plan)
                        # _get_zone_vpcs should never be called
                        mock_get_vpcs.assert_not_called()

    def test_update_r53_zones_multiple(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones = {
            'HostedZones': [
                {
                    'Id': 'z40',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                },
                {
                    'Id': 'z41',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': True},
                    'ResourceRecordSetCount': 123,
                },
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response('list_hosted_zones', list_hosted_zones)

        with self.assertRaises(Route53ProviderException):
            provider.update_r53_zones("unit.tests.")

    def test_get_r53_private_zones_with_get_zones_by_name(self):
        provider, stubber = (
            self._get_stubbed_get_zones_by_name_enabled_private_provider()
        )

        list_hosted_zones_by_name_resp = {
            'HostedZones': [
                {
                    'Id': 'z40',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                },
                {
                    'Id': 'z41',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': True},
                    'ResourceRecordSetCount': 123,
                },
            ],
            'DNSName': 'unit.tests.',
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp,
            {'DNSName': 'unit.tests.', 'MaxItems': '100'},
        )

        provider.update_r53_zones("unit.tests.")
        self.assertEqual(provider._r53_zones, {'unit.tests.': 'z41'})

    def test_get_r53_vpc_zones_with_get_zones_by_name(self):
        provider, stubber = (
            self._get_stubbed_get_zones_by_name_enabled_vpc_provider()
        )

        # list_hosted_zones_by_name returns zone IDs with /hostedzone/ prefix
        list_hosted_zones_by_name_resp = {
            'HostedZones': [
                {
                    'Id': '/hostedzone/z40',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': True},
                    'ResourceRecordSetCount': 123,
                },
                {
                    'Id': '/hostedzone/z41',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': True},
                    'ResourceRecordSetCount': 123,
                },
            ],
            'DNSName': 'unit.tests.',
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp,
            {'DNSName': 'unit.tests.', 'MaxItems': '100'},
        )

        # Single list_hosted_zones_by_vpc call returns only z41 (in our VPC)
        # This replaces the previous two get_hosted_zone calls
        list_hosted_zones_by_vpc_resp = {
            'HostedZoneSummaries': [
                {
                    'HostedZoneId': 'z41',
                    'Name': 'unit.tests.',
                    'Owner': {'OwningAccount': '123456789012'},
                }
            ],
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_hosted_zones_by_vpc',
            list_hosted_zones_by_vpc_resp,
            {'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'},
        )

        stubber.add_response(
            'get_hosted_zone',
            {
                'HostedZone': {
                    'Id': '/hostedzone/z41',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                },
                'VPCs': [{'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'}],
            },
            {'Id': '/hostedzone/z41'},
        )

        provider.update_r53_zones("unit.tests.")
        # Zone ID comes from list_hosted_zones_by_name (with /hostedzone/ prefix)
        self.assertEqual(
            provider._r53_zones, {'unit.tests.': '/hostedzone/z41'}
        )

    def test_update_r53_zones_with_get_zones_by_name(self):
        provider, stubber = (
            self._get_stubbed_get_zones_by_name_enabled_provider()
        )

        list_hosted_zones_by_name_resp = {
            'HostedZones': [
                {
                    'Id': 'z40',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                }
            ],
            'DNSName': 'unit.tests.',
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp,
            {'DNSName': 'unit.tests.', 'MaxItems': '100'},
        )

        provider.update_r53_zones("unit.tests.")
        self.assertEqual(provider._r53_zones, {'unit.tests.': 'z40'})

    def test_update_r53_zones_with_octal_replaced(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones = {
            'HostedZones': [
                {
                    'Id': 'z41',
                    'Name': '0\\05725.2.0.192.in-addr.arpa.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                }
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response('list_hosted_zones', list_hosted_zones)

        provider.update_r53_zones("0/25.2.0.192.in-addr.arpa.")
        self.assertEqual(
            provider._r53_zones, {'0/25.2.0.192.in-addr.arpa.': 'z41'}
        )

    def test_update_r53_zones_with_get_zones_by_name_octal_replaced(self):
        provider, stubber = (
            self._get_stubbed_get_zones_by_name_enabled_provider()
        )

        list_hosted_zones_by_name_resp = {
            'HostedZones': [
                {
                    'Id': 'z41',
                    'Name': '0\\05725.2.0.192.in-addr.arpa.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                }
            ],
            'DNSName': '0/25.2.0.192.in-addr.arpa.',
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp,
            {'DNSName': '0/25.2.0.192.in-addr.arpa.', 'MaxItems': '100'},
        )

        provider.update_r53_zones("0/25.2.0.192.in-addr.arpa.")
        self.assertEqual(
            provider._r53_zones, {'0/25.2.0.192.in-addr.arpa.': 'z41'}
        )

    # with fallback boto makes an unstubbed call to the 169. metadata api, this
    # stubs that bit out
    @patch('botocore.credentials.CredentialResolver.load_credentials')
    def test_process_desired_zone(self, fetch_metadata_token_mock):
        provider, stubber = self._get_stubbed_fallback_auth_provider()
        fetch_metadata_token_mock.side_effect = [None]

        # No records, essentially a no-op
        desired = Zone('unit.tests.', [])
        ns_record = Record.new(
            desired,
            '',
            data={
                'type': 'NS',
                'ttl': 1800,
                'values': ('ns1.unit.tests.', 'ns2.unit.tests.'),
            },
        )
        desired.add_record(ns_record)
        got = provider._process_desired_zone(desired)
        self.assertEqual(desired.records, got.records)

        # Record without any geos
        desired = Zone('unit.tests.', [])
        desired.add_record(ns_record)
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {'one': {'values': [{'value': '2.2.3.4'}]}},
                    'rules': [{'pool': 'one'}],
                },
            },
        )
        desired.add_record(record)
        got = provider._process_desired_zone(desired)
        self.assertEqual(desired.records, got.records)
        dynamic = [r for r in got.records if r._type == 'A'][0]
        self.assertEqual(1, len(dynamic.dynamic.rules))
        self.assertFalse('geos' in dynamic.dynamic.rules[0].data)

        # Record where all geos are supported
        desired = Zone('unit.tests.', [])
        desired.add_record(ns_record)
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': '1.2.3.4'}]},
                        'two': {'values': [{'value': '2.2.3.4'}]},
                    },
                    'rules': [
                        {'geos': ['EU', 'NA-US-OR'], 'pool': 'two'},
                        {'pool': 'one'},
                    ],
                },
            },
        )
        desired.add_record(record)
        got = provider._process_desired_zone(desired)
        dynamic = [r for r in got.records if r._type == 'A'][0]
        self.assertEqual(2, len(dynamic.dynamic.rules))
        self.assertEqual(
            ['EU', 'NA-US-OR'], dynamic.dynamic.rules[0].data['geos']
        )
        self.assertFalse('geos' in dynamic.dynamic.rules[1].data)

        # Record with NA-CA-* only rule which is removed
        desired = Zone('unit.tests.', [])
        desired.add_record(ns_record)
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': '1.2.3.4'}]},
                        'two': {'values': [{'value': '2.2.3.4'}]},
                    },
                    'rules': [
                        {'geos': ['NA-CA-BC'], 'pool': 'two'},
                        {'pool': 'one'},
                    ],
                },
            },
        )
        desired.add_record(record)
        got = provider._process_desired_zone(desired)
        dynamic = [r for r in got.records if r._type == 'A'][0]
        self.assertEqual(1, len(dynamic.dynamic.rules))
        self.assertFalse('geos' in dynamic.dynamic.rules[0].data)

        # Record with NA-CA-* rule combined with other geos, filtered
        desired = Zone('unit.tests.', [])
        desired.add_record(ns_record)
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': '1.2.3.4'}]},
                        'two': {'values': [{'value': '2.2.3.4'}]},
                    },
                    'rules': [
                        {'geos': ['EU', 'NA-CA-NB', 'NA-US-OR'], 'pool': 'two'},
                        {'pool': 'one'},
                    ],
                },
            },
        )
        desired.add_record(record)
        got = provider._process_desired_zone(desired)
        dynamic = [r for r in got.records if r._type == 'A'][0]
        self.assertEqual(2, len(dynamic.dynamic.rules))
        self.assertEqual(
            ['EU', 'NA-US-OR'], dynamic.dynamic.rules[0].data['geos']
        )
        self.assertFalse('geos' in dynamic.dynamic.rules[1].data)

        # unsupported healthcheck protocol
        desired = Zone('unit.tests.', [])
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': '1.2.3.4'}]},
                        'two': {'values': [{'value': '2.2.3.4'}]},
                    },
                    'rules': [
                        {'geos': ['EU', 'NA-CA-NB', 'NA-US-OR'], 'pool': 'two'},
                        {'pool': 'one'},
                    ],
                },
                'octodns': {'healthcheck': {'protocol': 'ICMP'}},
            },
            lenient=True,
        )
        desired.add_record(record)
        with self.assertRaises(SupportsException) as ctx:
            provider._process_desired_zone(desired)
        self.assertEqual(
            'test: healthcheck protocol "ICMP" not supported',
            str(ctx.exception),
        )

        # mixed geo and subnet rules
        desired = Zone('unit.tests.', [])
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': '1.2.3.4'}]},
                        'two': {'values': [{'value': '2.2.3.4'}]},
                    },
                    'rules': [
                        {'subnets': ['10.0.0.0/8'], 'pool': 'one'},
                        {'geos': ['EU', 'NA-US-OR'], 'pool': 'two'},
                        {'pool': 'one'},
                    ],
                },
            },
        )
        desired.add_record(record)
        with self.assertRaises(SupportsException) as ctx:
            provider._process_desired_zone(desired)
        self.assertEqual(
            'test: mixed geo and subnet rules not supported '
            'for a.unit.tests.',
            str(ctx.exception),
        )

    # with fallback boto makes an unstubbed call to the 169. metadata api, this
    # stubs that bit out
    @patch('botocore.credentials.CredentialResolver.load_credentials')
    def test_populate_with_fallback(self, fetch_metadata_token_mock):
        provider, stubber = self._get_stubbed_fallback_auth_provider()
        fetch_metadata_token_mock.side_effect = [None]

        got = Zone('unit.tests.', [])
        with self.assertRaises(ClientError):
            stubber.add_client_error('list_hosted_zones')
            provider.populate(got)

    @patch('octodns_route53.auth.Session')
    def test_leverage_named_profile(self, session_cls_mock):
        session_mock = Mock()
        session_mock.client.side_effect = [Mock()]
        session_cls_mock.side_effect = [session_mock]
        Route53Provider(id='test', profile="test-profile")
        session_cls_mock.assert_called_once_with(profile_name="test-profile")
        session_mock.client.assert_called_once_with(
            service_name='route53', config=None
        )

    @patch('octodns_route53.auth.Session')
    def test_populate_with_role_acquisition(self, session_cls_mock):
        # a mock so that when `assume_role` is called on it we get back new
        # assumed credentials
        assume_role_mock = Mock()
        assume_role_mock.assume_role.side_effect = [
            {
                'Credentials': {
                    'AccessKeyId': 42,
                    'SecretAccessKey': 43,
                    'Expiration': 44,
                    'SessionToken': 45,
                }
            }
        ]
        # first call will be for the STS client which needs to assume role,
        # the second call will be for the route53 client, it won't be used
        session_mock1 = Mock()
        session_mock1.client.side_effect = [assume_role_mock]
        session_mock2 = Mock()
        session_mock2.client.side_effect = [Mock()]
        session_cls_mock.side_effect = [session_mock1, session_mock2]
        # now create our provider
        role_arn = 'arn:aws:iam:12345:role/foo'
        Route53Provider(
            id='test',
            access_key_id='abc',
            secret_access_key='123',
            role_arn=role_arn,
        )
        # make sure assume role was called with the exepected role_arn
        session_cls_mock.assert_has_calls(
            [
                call(
                    aws_access_key_id='abc',
                    aws_secret_access_key='123',
                    aws_session_token=None,
                ),
                call(
                    aws_access_key_id=42,
                    aws_secret_access_key=43,
                    aws_session_token=45,
                ),
            ]
        )
        assume_role_mock.assume_role.assert_called_once_with(
            RoleArn=role_arn, RoleSessionName='octodns-route53-test'
        )
        session_mock1.client.assert_called_once_with(
            service_name='sts', config=None
        )
        session_mock2.client.assert_called_once_with(
            service_name='route53', config=None
        )

    def test_list_zones(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'},
                {'Name': 'alpha.com.', 'Id': 'z43', 'CallerReference': 'abd'},
            ],
            'Marker': '',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})
        self.assertEqual(['alpha.com.', 'unit.tests.'], provider.list_zones())

    def test_list_zones_multiple(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones_mutliple_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'},
                {'Name': 'unit.tests.', 'Id': 'z43', 'CallerReference': 'abd'},
            ],
            'Marker': '',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_hosted_zones', list_hosted_zones_mutliple_resp, {}
        )
        with self.assertRaises(Route53ProviderException):
            provider.list_zones()

    def test_list_private_zones(self):
        provider, stubber = self._get_stubbed_private_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {
                    'Name': 'unit.tests.',
                    'Id': 'z42',
                    'CallerReference': 'abc',
                    'Config': {'PrivateZone': False},
                },
                {
                    'Name': 'alpha.com.',
                    'Id': 'z43',
                    'CallerReference': 'abd',
                    'Config': {'PrivateZone': True},
                },
            ],
            'Marker': '',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})
        self.assertEqual(['alpha.com.'], provider.list_zones())

    def test_list_zones_vpc(self):
        provider, stubber = self._get_stubbed_vpc_provider()

        list_hosted_zones_by_vpc_resp = {
            'HostedZoneSummaries': [
                {
                    # Zone ID without /hostedzone/ prefix (will be normalized)
                    'HostedZoneId': 'z42',
                    'Name': 'unit.tests.',
                    'Owner': {'OwningAccount': '123456789012'},
                },
                {
                    # Zone ID already has /hostedzone/ prefix (no normalization needed)
                    'HostedZoneId': '/hostedzone/z43',
                    'Name': 'alpha.com.',
                    'Owner': {'OwningAccount': '123456789012'},
                },
            ],
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_vpc',
            list_hosted_zones_by_vpc_resp,
            {'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'},
        )

        stubber.add_response(
            'get_hosted_zone',
            {
                'HostedZone': {
                    'Id': '/hostedzone/z42',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                },
                'VPCs': [{'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'}],
            },
            {'Id': '/hostedzone/z42'},
        )

        stubber.add_response(
            'get_hosted_zone',
            {
                'HostedZone': {
                    'Id': '/hostedzone/z43',
                    'Name': 'alpha.com.',
                    'CallerReference': 'abc',
                },
                'VPCs': [{'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'}],
            },
            {'Id': '/hostedzone/z43'},
        )

        self.assertEqual(['alpha.com.', 'unit.tests.'], provider.list_zones())

    def test_list_zones_vpc_pagination(self):
        provider, stubber = self._get_stubbed_vpc_provider()

        # First page
        list_hosted_zones_by_vpc_resp_1 = {
            'HostedZoneSummaries': [
                {
                    'HostedZoneId': 'z42',
                    'Name': 'unit.tests.',
                    'Owner': {'OwningAccount': '123456789012'},
                }
            ],
            'MaxItems': '100',
            'NextToken': 'token123',
        }

        # Second page
        list_hosted_zones_by_vpc_resp_2 = {
            'HostedZoneSummaries': [
                {
                    'HostedZoneId': 'z43',
                    'Name': 'alpha.com.',
                    'Owner': {'OwningAccount': '123456789012'},
                }
            ],
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_vpc',
            list_hosted_zones_by_vpc_resp_1,
            {'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'},
        )
        stubber.add_response(
            'list_hosted_zones_by_vpc',
            list_hosted_zones_by_vpc_resp_2,
            {
                'VPCId': 'vpc-12345678',
                'VPCRegion': 'us-east-1',
                'NextToken': 'token123',
            },
        )

        stubber.add_response(
            'get_hosted_zone',
            {
                'HostedZone': {
                    'Id': '/hostedzone/z42',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                },
                'VPCs': [{'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'}],
            },
            {'Id': '/hostedzone/z42'},
        )

        stubber.add_response(
            'get_hosted_zone',
            {
                'HostedZone': {
                    'Id': '/hostedzone/z43',
                    'Name': 'alpha.com.',
                    'CallerReference': 'abc',
                },
                'VPCs': [{'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'}],
            },
            {'Id': '/hostedzone/z43'},
        )

        self.assertEqual(['alpha.com.', 'unit.tests.'], provider.list_zones())

    def test_delegated_list_zones(self):
        provider, stubber = self._get_stubbed_delegation_set_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'},
                {'Name': 'alpha.com.', 'Id': 'z43', 'CallerReference': 'abd'},
            ],
            'Marker': '',
            'IsTruncated': True,
            'NextMarker': 'm',
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_hosted_zones',
            list_hosted_zones_resp,
            {'DelegationSetId': provider.delegation_set_id},
        )
        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'other.tests.', 'Id': 'z43', 'CallerReference': 'abe'},
                {'Name': 'beta.com.', 'Id': 'z45', 'CallerReference': 'abf'},
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_hosted_zones',
            list_hosted_zones_resp,
            {'DelegationSetId': provider.delegation_set_id, 'Marker': 'm'},
        )
        self.assertEqual(
            ['alpha.com.', 'beta.com.', 'other.tests.', 'unit.tests.'],
            provider.list_zones(),
        )

    def test_populate(self):
        provider, stubber = self._get_stubbed_provider()

        got = Zone('unit.tests.', [])
        with self.assertRaises(ClientError):
            stubber.add_client_error('list_hosted_zones')
            provider.populate(got)

        with self.assertRaises(ClientError):
            list_hosted_zones_resp = {
                'HostedZones': [
                    {
                        'Name': 'unit.tests.',
                        'Id': 'z42',
                        'CallerReference': 'abc',
                    }
                ],
                'Marker': 'm',
                'IsTruncated': False,
                'MaxItems': '100',
            }
            stubber.add_response(
                'list_hosted_zones', list_hosted_zones_resp, {}
            )
            stubber.add_client_error(
                'list_resource_record_sets',
                expected_params={'HostedZoneId': u'z42'},
            )
            provider.populate(got)
            stubber.assert_no_pending_responses()

        # list_hosted_zones has been cached from now on so we don't have to
        # worry about stubbing it

        list_resource_record_sets_resp_p1 = {
            'ResourceRecordSets': [
                {
                    'Name': 'simple.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [
                        {'Value': '1.2.3.4'},
                        {'Value': '2.2.3.4'},
                    ],
                    'TTL': 60,
                },
                {
                    'Name': 'unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [
                        {'Value': '2.2.3.4'},
                        {'Value': '3.2.3.4'},
                    ],
                    'TTL': 61,
                },
                {
                    'Name': 'ignored.unit.tests.',
                    'TrafficPolicyInstanceId': 'foo',
                    'TTL': 60,
                    'Type': 'A',
                },
            ],
            'IsTruncated': True,
            'NextRecordName': 'next_name',
            'NextRecordType': 'next_type',
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp_p1,
            {'HostedZoneId': 'z42'},
        )

        list_resource_record_sets_resp_p2 = {
            'ResourceRecordSets': [
                {
                    'Name': 'cname.unit.tests.',
                    'Type': 'CNAME',
                    'ResourceRecords': [{'Value': 'unit.tests.'}],
                    'TTL': 62,
                },
                {
                    'Name': 'txt.unit.tests.',
                    'Type': 'TXT',
                    'ResourceRecords': [
                        {'Value': '"Hello World!"'},
                        {'Value': '"Goodbye World?"'},
                    ],
                    'TTL': 63,
                },
                {
                    'Name': 'unit.tests.',
                    'Type': 'MX',
                    'ResourceRecords': [
                        {'Value': '10 smtp-1.unit.tests.'},
                        {'Value': '20  smtp-2.unit.tests.'},
                    ],
                    'TTL': 64,
                },
                {
                    'Name': 'naptr.unit.tests.',
                    'Type': 'NAPTR',
                    'ResourceRecords': [
                        {
                            'Value': '10 20 "U" "SIP+D2U" '
                            '"!^.*$!sip:info@bar.example.com!" .'
                        }
                    ],
                    'TTL': 65,
                },
                {
                    'Name': '_srv._tcp.unit.tests.',
                    'Type': 'SRV',
                    'ResourceRecords': [
                        {'Value': '10 20 30 cname.unit.tests.'}
                    ],
                    'TTL': 66,
                },
                {
                    'Name': 'unit.tests.',
                    'Type': 'NS',
                    'ResourceRecords': [{'Value': 'ns1.unit.tests.'}],
                    'TTL': 67,
                },
                {
                    'Name': 'sub.unit.tests.',
                    'Type': 'NS',
                    'ResourceRecords': [
                        {'Value': '5.2.3.4.'},
                        {'Value': '6.2.3.4.'},
                    ],
                    'TTL': 68,
                },
                {
                    'Name': 'soa.unit.tests.',
                    'Type': 'SOA',
                    'ResourceRecords': [{'Value': 'ns1.unit.tests.'}],
                    'TTL': 69,
                },
                {
                    'Name': 'unit.tests.',
                    'Type': 'CAA',
                    'ResourceRecords': [
                        {
                            'Value': '0 issue "ca.unit.tests; cansignhttpexchanges=yes"'
                        }
                    ],
                    'TTL': 69,
                },
                {
                    'Name': 'dskey.unit.tests.',
                    'Type': 'DS',
                    'ResourceRecords': [
                        {
                            'Value': '60485 5 1 2BB183AF5F22588179A53B0A 98631FAD1A292118'
                        }
                    ],
                    'TTL': 70,
                },
                {
                    'AliasTarget': {
                        'HostedZoneId': 'Z119WBBTVP5WFX',
                        'EvaluateTargetHealth': False,
                        'DNSName': 'unit.tests.',
                    },
                    'Type': 'A',
                    'Name': 'alias.unit.tests.',
                },
                {
                    'AliasTarget': {
                        'HostedZoneId': 'Z119WBBTVP5WFX',
                        'EvaluateTargetHealth': False,
                        'DNSName': 'naptr.unit.tests.',
                    },
                    'Type': 'NAPTR',
                    'Name': 'alias.unit.tests.',
                },
                {
                    'AliasTarget': {
                        'HostedZoneId': 'Z35SXDOTRQ7X7K',
                        'EvaluateTargetHealth': True,
                        'DNSName': 'dualstack.octodns-testing-1425816977.'
                        'us-east-1.elb.amazonaws.com.',
                    },
                    'Type': 'A',
                    'Name': 'alb.unit.tests.',
                },
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp_p2,
            {
                'HostedZoneId': 'z42',
                'StartRecordName': 'next_name',
                'StartRecordType': 'next_type',
            },
        )

        # Load everything
        provider.populate(got)
        # Make sure we got what we expected
        changes = self.expected.changes(got, SimpleProvider())
        self.assertEqual(0, len(changes))
        stubber.assert_no_pending_responses()

        # Populate a zone that doesn't exist
        nonexistent = Zone('does.not.exist.', [])
        provider.populate(nonexistent)
        self.assertEqual(set(), nonexistent.records)

    def test_populate_for_octal_replaced_domain_name(self):
        provider, stubber = self._get_stubbed_provider()

        expected = Zone('0/25.2.0.192.in-addr.arpa.', [])
        record = Record.new(
            expected,
            '1',
            {'ttl': 30, 'type': 'PTR', 'value': 'hostname.example.com.'},
        )
        expected.add_record(record)

        got = Zone('0/25.2.0.192.in-addr.arpa.', [])

        list_hosted_zones_resp = {
            'HostedZones': [
                {
                    'Name': '0\\05725.2.0.192.in-addr.arpa.',
                    'Id': 'z41',
                    'CallerReference': 'abc',
                }
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})
        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': '1.0\\05725.2.0.192.in-addr.arpa.',
                    'Type': 'PTR',
                    'ResourceRecords': [{'Value': 'hostname.example.com.'}],
                    'TTL': 30,
                }
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z41'},
        )

        # Load everything
        provider.populate(got)
        # Make sure we got what we expected
        changes = expected.changes(got, SimpleProvider())
        self.assertEqual(0, len(changes))
        stubber.assert_no_pending_responses()

    def test_sync(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'}
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})
        list_resource_record_sets_resp = {
            'ResourceRecordSets': [],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )

        plan = provider.plan(self.expected)
        self.assertEqual(13, len(plan.changes))
        self.assertTrue(plan.exists)
        for change in plan.changes:
            self.assertIsInstance(change, Create)
        stubber.assert_no_pending_responses()

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': self.health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )
        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'id',
                    'Status': 'PENDING',
                    'SubmittedAt': '2017-01-29T01:02:03Z',
                }
            },
            {'HostedZoneId': 'z42', 'ChangeBatch': ANY},
        )

        self.assertEqual(13, provider.apply(plan))
        stubber.assert_no_pending_responses()

        # Delete by monkey patching in a populate that includes an extra record
        def add_extra_populate(existing, target, lenient):
            for record in self.expected.records:
                existing.add_record(record)
            record = Record.new(
                existing,
                'extra',
                {'ttl': 99, 'type': 'A', 'values': ['9.9.9.9']},
            )
            existing.add_record(record)

        provider.populate = add_extra_populate
        change_resource_record_sets_params = {
            'ChangeBatch': {
                'Changes': [
                    {
                        'Action': 'DELETE',
                        'ResourceRecordSet': {
                            'Name': 'extra.unit.tests.',
                            'ResourceRecords': [{'Value': u'9.9.9.9'}],
                            'TTL': 99,
                            'Type': 'A',
                        },
                    }
                ],
                u'Comment': ANY,
            },
            'HostedZoneId': u'z42',
        }
        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'id',
                    'Status': 'PENDING',
                    'SubmittedAt': '2017-01-29T01:02:03Z',
                }
            },
            change_resource_record_sets_params,
        )
        plan = provider.plan(self.expected)
        self.assertEqual(1, len(plan.changes))
        self.assertIsInstance(plan.changes[0], Delete)
        self.assertEqual(1, provider.apply(plan))
        stubber.assert_no_pending_responses()

    def test_sync_create(self):
        provider, stubber = self._get_stubbed_provider()

        got = Zone('unit.tests.', [])

        list_hosted_zones_resp = {
            'HostedZones': [],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        plan = provider.plan(self.expected)
        self.assertEqual(13, len(plan.changes))
        self.assertFalse(plan.exists)
        for change in plan.changes:
            self.assertIsInstance(change, Create)
        stubber.assert_no_pending_responses()

        create_hosted_zone_resp = {
            'HostedZone': {
                'Name': 'unit.tests.',
                'Id': 'z42',
                'CallerReference': 'abc',
            },
            'ChangeInfo': {
                'Id': 'a12',
                'Status': 'PENDING',
                'SubmittedAt': '2017-01-29T01:02:03Z',
                'Comment': 'hrm',
            },
            'DelegationSet': {
                'Id': 'b23',
                'CallerReference': 'blip',
                'NameServers': ['n12.unit.tests.'],
            },
            'Location': 'us-east-1',
        }
        stubber.add_response(
            'create_hosted_zone',
            create_hosted_zone_resp,
            {'Name': got.name, 'CallerReference': ANY},
        )

        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': 'a.unit.tests.',
                    'Type': 'A',
                    'GeoLocation': {'ContinentCode': 'NA'},
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                }
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': self.health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'id',
                    'Status': 'PENDING',
                    'SubmittedAt': '2017-01-29T01:02:03Z',
                }
            },
            {'HostedZoneId': 'z42', 'ChangeBatch': ANY},
        )

        self.assertEqual(13, provider.apply(plan))
        stubber.assert_no_pending_responses()

    def test_sync_create_with_delegation_set(self):
        provider, stubber = self._get_stubbed_delegation_set_provider()

        got = Zone('unit.tests.', [])

        list_hosted_zones_resp = {
            'HostedZones': [],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        plan = provider.plan(self.expected)
        self.assertEqual(13, len(plan.changes))
        self.assertFalse(plan.exists)
        for change in plan.changes:
            self.assertIsInstance(change, Create)
        stubber.assert_no_pending_responses()

        create_hosted_zone_resp = {
            'HostedZone': {
                'Name': 'unit.tests.',
                'Id': 'z42',
                'CallerReference': 'abc',
            },
            'ChangeInfo': {
                'Id': 'a12',
                'Status': 'PENDING',
                'SubmittedAt': '2017-01-29T01:02:03Z',
                'Comment': 'hrm',
            },
            'DelegationSet': {
                'Id': 'b23',
                'CallerReference': 'blip',
                'NameServers': ['n12.unit.tests.'],
            },
            'Location': 'us-east-1',
        }
        stubber.add_response(
            'create_hosted_zone',
            create_hosted_zone_resp,
            {
                'Name': got.name,
                'CallerReference': ANY,
                'DelegationSetId': 'ABCDEFG123456',
            },
        )

        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': 'a.unit.tests.',
                    'Type': 'A',
                    'GeoLocation': {'ContinentCode': 'NA'},
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                }
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': self.health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'id',
                    'Status': 'PENDING',
                    'SubmittedAt': '2017-01-29T01:02:03Z',
                }
            },
            {'HostedZoneId': 'z42', 'ChangeBatch': ANY},
        )

        self.assertEqual(13, provider.apply(plan))
        stubber.assert_no_pending_responses()

    def test_sync_create_private(self):
        provider, stubber = self._get_stubbed_private_provider()

        got = Zone('unit.tests.', [])

        list_hosted_zones_resp = {
            'HostedZones': [],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        plan = provider.plan(self.expected)
        self.assertEqual(13, len(plan.changes))
        self.assertFalse(plan.exists)
        for change in plan.changes:
            self.assertIsInstance(change, Create)
        stubber.assert_no_pending_responses()

        create_hosted_zone_resp = {
            'HostedZone': {
                'Name': 'unit.tests.',
                'Id': 'z42',
                'CallerReference': 'abc',
                'Config': {'PrivateZone': True},
            },
            'ChangeInfo': {
                'Id': 'a12',
                'Status': 'PENDING',
                'SubmittedAt': '2017-01-29T01:02:03Z',
                'Comment': 'hrm',
            },
            'DelegationSet': {
                'Id': 'b23',
                'CallerReference': 'blip',
                'NameServers': ['n12.unit.tests.'],
            },
            'Location': 'us-east-1',
        }
        stubber.add_response(
            'create_hosted_zone',
            create_hosted_zone_resp,
            {
                'Name': got.name,
                'CallerReference': ANY,
                'HostedZoneConfig': {'PrivateZone': True},
            },
        )

        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': 'a.unit.tests.',
                    'Type': 'A',
                    'GeoLocation': {'ContinentCode': 'NA'},
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                }
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': self.health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'id',
                    'Status': 'PENDING',
                    'SubmittedAt': '2017-01-29T01:02:03Z',
                }
            },
            {'HostedZoneId': 'z42', 'ChangeBatch': ANY},
        )

        self.assertEqual(13, provider.apply(plan))
        stubber.assert_no_pending_responses()

    def test_sync_create_vpc(self):
        provider, stubber = self._get_stubbed_vpc_provider()

        got = Zone('unit.tests.', [])

        # Zone doesn't exist yet
        list_hosted_zones_by_vpc_resp = {
            'HostedZoneSummaries': [],
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_hosted_zones_by_vpc',
            list_hosted_zones_by_vpc_resp,
            {'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'},
        )

        create_hosted_zone_resp = {
            'HostedZone': {
                'Name': 'unit.tests.',
                'Id': 'z42',
                'CallerReference': 'abc',
                'Config': {'PrivateZone': True},
            },
            'ChangeInfo': {
                'Id': 'a12',
                'Status': 'PENDING',
                'SubmittedAt': '2017-01-29T01:02:03Z',
                'Comment': 'hrm',
            },
            'DelegationSet': {
                'Id': 'b23',
                'CallerReference': 'blip',
                'NameServers': ['n12.unit.tests.'],
            },
            'VPC': {'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'},
            'Location': 'us-east-1',
        }
        stubber.add_response(
            'create_hosted_zone',
            create_hosted_zone_resp,
            {
                'Name': got.name,
                'CallerReference': ANY,
                'VPC': {'VPCId': 'vpc-12345678', 'VPCRegion': 'us-east-1'},
            },
        )

        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': 'a.unit.tests.',
                    'Type': 'A',
                    'GeoLocation': {'ContinentCode': 'NA'},
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                }
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': self.health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'id',
                    'Status': 'PENDING',
                    'SubmittedAt': '2017-01-29T01:02:03Z',
                }
            },
            {'HostedZoneId': 'z42', 'ChangeBatch': ANY},
        )

        plan = provider.plan(self.expected)
        self.assertEqual(13, len(plan.changes))
        self.assertFalse(plan.exists)
        for change in plan.changes:
            self.assertIsInstance(change, Create)

        self.assertEqual(13, provider.apply(plan))
        stubber.assert_no_pending_responses()

    def test_health_checks_pagination(self):
        provider, stubber = self._get_stubbed_provider()

        health_checks_p1 = [
            {
                'Id': '43',
                'CallerReference': 'abc123',
                'HealthCheckConfig': {
                    'Disabled': False,
                    'EnableSNI': True,
                    'Inverted': False,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'unit.tests',
                    'IPAddress': '9.2.3.4',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                    'FailureThreshold': 6,
                },
                'HealthCheckVersion': 2,
            }
        ]
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': health_checks_p1,
                'IsTruncated': True,
                'MaxItems': '2',
                'Marker': '',
                'NextMarker': 'moar',
            },
        )

        health_checks_p2 = [
            {
                'Id': '44',
                'CallerReference': self.caller_ref,
                'HealthCheckConfig': {
                    'Disabled': False,
                    'EnableSNI': True,
                    'Inverted': False,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'unit.tests',
                    'IPAddress': '8.2.3.4',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                    'FailureThreshold': 6,
                },
                'HealthCheckVersion': 2,
            }
        ]
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': health_checks_p2,
                'IsTruncated': False,
                'MaxItems': '2',
                'Marker': 'moar',
            },
            {'Marker': 'moar'},
        )

        health_checks = provider.health_checks
        self.assertEqual({'44': health_checks_p2[0]}, health_checks)
        stubber.assert_no_pending_responses()

    def test_health_check_status_support(self):
        provider, stubber = self._get_stubbed_provider()

        health_checks = [
            {
                'Id': '42',
                'CallerReference': self.caller_ref,
                'HealthCheckConfig': {
                    'Disabled': False,
                    'EnableSNI': True,
                    'Inverted': False,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'unit.tests',
                    'IPAddress': '1.1.1.1',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                    'FailureThreshold': 6,
                },
                'HealthCheckVersion': 2,
            },
            {
                'Id': '43',
                'CallerReference': self.caller_ref,
                'HealthCheckConfig': {
                    'Disabled': True,
                    'EnableSNI': True,
                    'Inverted': False,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'unit.tests',
                    'IPAddress': '2.2.2.2',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                    'FailureThreshold': 6,
                },
                'HealthCheckVersion': 2,
            },
            {
                'Id': '44',
                'CallerReference': self.caller_ref,
                'HealthCheckConfig': {
                    'Disabled': True,
                    'EnableSNI': True,
                    'Inverted': True,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'unit.tests',
                    'IPAddress': '3.3.3.3',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                    'FailureThreshold': 6,
                },
                'HealthCheckVersion': 2,
            },
        ]
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': health_checks,
                'IsTruncated': False,
                'MaxItems': '20',
                'Marker': '',
            },
        )

        health_checks = provider.health_checks

        # get without create
        record = Record.new(
            self.expected,
            '',
            {
                'ttl': 61,
                'type': 'A',
                'value': '5.5.5.5',
                'dynamic': {
                    'pools': {'main': {'values': [{'value': '6.6.6.6'}]}},
                    'rules': [{'pool': 'main'}],
                },
            },
        )
        self.assertEqual(
            '42', provider.get_health_check_id(record, '1.1.1.1', 'obey', False)
        )
        self.assertEqual(
            None, provider.get_health_check_id(record, '2.2.2.2', 'up', False)
        )
        self.assertEqual(
            '44', provider.get_health_check_id(record, '3.3.3.3', 'down', False)
        )

        # If we're not allowed to create we won't find a health check for
        # 1.1.1.1 with status up or down
        self.assertFalse(
            provider.get_health_check_id(record, '1.1.1.1', 'up', False)
        )
        self.assertFalse(
            provider.get_health_check_id(record, '1.1.1.1', 'down', False)
        )

    def test_health_check_create(self):
        provider, stubber = self._get_stubbed_provider()

        # No match based on type
        caller_ref = f'{Route53Provider.HEALTH_CHECK_VERSION}:AAAA:foo1234'
        health_checks = [
            {
                'Id': '42',
                # No match based on version
                'CallerReference': '9999:A:foo1234',
                'HealthCheckConfig': {
                    'Disabled': False,
                    'EnableSNI': True,
                    'Inverted': False,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'unit.tests',
                    'IPAddress': '4.2.3.4',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                },
                'HealthCheckVersion': 2,
            },
            {
                'Id': '43',
                'CallerReference': caller_ref,
                'HealthCheckConfig': {
                    'Disabled': False,
                    'EnableSNI': True,
                    'Inverted': False,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'unit.tests',
                    'IPAddress': '4.2.3.4',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                    'FailureThreshold': 6,
                },
                'HealthCheckVersion': 2,
            },
        ]
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        health_check_config = {
            'Disabled': False,
            'EnableSNI': False,
            'Inverted': False,
            'FailureThreshold': 6,
            'FullyQualifiedDomainName': 'foo.bar.com',
            'IPAddress': '4.2.3.4',
            'MeasureLatency': True,
            'Port': 8080,
            'RequestInterval': 10,
            'ResourcePath': '/_status',
            'Type': 'HTTP',
        }
        stubber.add_response(
            'create_health_check',
            {
                'HealthCheck': {
                    'Id': '42',
                    'CallerReference': self.caller_ref,
                    'HealthCheckConfig': health_check_config,
                    'HealthCheckVersion': 1,
                },
                'Location': 'http://url',
            },
            {'CallerReference': ANY, 'HealthCheckConfig': health_check_config},
        )
        stubber.add_response('change_tags_for_resource', {})

        health_check_config = {
            'Disabled': False,
            'EnableSNI': False,
            'Inverted': False,
            'FailureThreshold': 6,
            'FullyQualifiedDomainName': '4.2.3.4',
            'IPAddress': '4.2.3.4',
            'MeasureLatency': True,
            'Port': 8080,
            'RequestInterval': 10,
            'FailureThreshold': 6,
            'ResourcePath': '/_status',
            'Type': 'HTTP',
        }
        stubber.add_response(
            'create_health_check',
            {
                'HealthCheck': {
                    'Id': '43',
                    'CallerReference': self.caller_ref,
                    'HealthCheckConfig': health_check_config,
                    'HealthCheckVersion': 1,
                },
                'Location': 'http://url',
            },
            {'CallerReference': ANY, 'HealthCheckConfig': health_check_config},
        )
        stubber.add_response('change_tags_for_resource', {})

        record = Record.new(
            self.expected,
            '',
            {
                'ttl': 61,
                'type': 'A',
                'values': ['2.2.3.4', '3.2.3.4'],
                'dynamic': {
                    'pools': {'AF': {'values': [{'value': '4.2.3.4'}]}},
                    'rules': [{'pool': 'AF'}],
                },
                'octodns': {
                    'healthcheck': {
                        'host': 'foo.bar.com',
                        'path': '/_status',
                        'port': 8080,
                        'protocol': 'HTTP',
                    }
                },
            },
        )

        # if not allowed to create returns none
        value = record.dynamic.pools['AF'].data['values'][0]['value']
        id = provider.get_health_check_id(record, value, 'obey', False)
        self.assertFalse(id)

        # when allowed to create we do
        id = provider.get_health_check_id(record, value, 'obey', True)
        self.assertEqual('42', id)

        # when allowed to create and when host is None
        record.octodns['healthcheck']['host'] = None
        id = provider.get_health_check_id(record, value, 'obey', True)
        self.assertEqual('43', id)
        stubber.assert_no_pending_responses()

        # A CNAME style healthcheck, without a value

        health_check_config = {
            'Disabled': False,
            'EnableSNI': False,
            'Inverted': False,
            'FailureThreshold': 6,
            'FullyQualifiedDomainName': 'target-1.unit.tests.',
            'MeasureLatency': True,
            'Port': 8080,
            'RequestInterval': 10,
            'FailureThreshold': 6,
            'ResourcePath': '/_status',
            'Type': 'HTTP',
        }
        stubber.add_response(
            'create_health_check',
            {
                'HealthCheck': {
                    'Id': '42',
                    'CallerReference': self.caller_ref,
                    'HealthCheckConfig': health_check_config,
                    'HealthCheckVersion': 1,
                },
                'Location': 'http://url',
            },
            {'CallerReference': ANY, 'HealthCheckConfig': health_check_config},
        )
        stubber.add_response('change_tags_for_resource', {})

        id = provider.get_health_check_id(
            record, 'target-1.unit.tests.', 'obey', True
        )
        self.assertEqual('42', id)
        stubber.assert_no_pending_responses()

        # TCP health check

        health_check_config = {
            'Disabled': False,
            'EnableSNI': False,
            'Inverted': False,
            'FailureThreshold': 6,
            'FullyQualifiedDomainName': 'target-1.unit.tests.',
            'MeasureLatency': True,
            'Port': 8080,
            'RequestInterval': 10,
            'FailureThreshold': 6,
            'Type': 'TCP',
        }
        stubber.add_response(
            'create_health_check',
            {
                'HealthCheck': {
                    'Id': '42',
                    'CallerReference': self.caller_ref,
                    'HealthCheckConfig': health_check_config,
                    'HealthCheckVersion': 1,
                },
                'Location': 'http://url',
            },
            {'CallerReference': ANY, 'HealthCheckConfig': health_check_config},
        )
        stubber.add_response('change_tags_for_resource', {})

        record.octodns['healthcheck']['protocol'] = 'TCP'
        id = provider.get_health_check_id(
            record, 'target-1.unit.tests.', 'obey', True
        )
        self.assertEqual('42', id)
        stubber.assert_no_pending_responses()

    def test_health_check_wildcard_record(self):
        provider, stubber = self._get_stubbed_provider()

        # Test wildcard record with health check
        # Wildcard characters (*) are not allowed in Route53 tags
        # Should be sanitized to avoid API errors

        health_checks = []
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        health_check_config = {
            'Disabled': False,
            'EnableSNI': True,
            'Inverted': False,
            'FailureThreshold': 6,
            'FullyQualifiedDomainName': 'api.example.com',
            'IPAddress': '4.2.3.4',
            'MeasureLatency': True,
            'Port': 443,
            'RequestInterval': 10,
            'ResourcePath': '/_health',
            'Type': 'HTTPS',
        }
        stubber.add_response(
            'create_health_check',
            {
                'HealthCheck': {
                    'Id': '44',
                    'CallerReference': self.caller_ref,
                    'HealthCheckConfig': health_check_config,
                    'HealthCheckVersion': 1,
                },
                'Location': 'http://url',
            },
            {'CallerReference': ANY, 'HealthCheckConfig': health_check_config},
        )

        # Verify that the tag value is sanitized (no * characters)
        # The sanitized name should replace * with -
        stubber.add_response(
            'change_tags_for_resource',
            {},
            {
                'ResourceType': 'healthcheck',
                'ResourceId': '44',
                'AddTags': [
                    {
                        'Key': 'Name',
                        'Value': '-.api.unit.tests.:A - 4.2.3.4',  # * replaced with -
                    }
                ],
            },
        )

        # Create a wildcard A record with dynamic config
        record = Record.new(
            self.expected,
            '*.api',  # Wildcard record name
            {
                'ttl': 60,
                'type': 'A',
                'values': ['4.2.3.4'],
                'dynamic': {
                    'pools': {'default': {'values': [{'value': '4.2.3.4'}]}},
                    'rules': [{'pool': 'default'}],
                },
                'octodns': {
                    'healthcheck': {
                        'host': 'api.example.com',
                        'path': '/_health',
                        'port': 443,
                        'protocol': 'HTTPS',
                    }
                },
            },
        )

        value = record.dynamic.pools['default'].data['values'][0]['value']
        id = provider.get_health_check_id(record, value, 'obey', True)
        self.assertEqual('44', id)
        stubber.assert_no_pending_responses()

    def test_health_check_provider_options(self):
        provider, stubber = self._get_stubbed_provider()
        record = Record.new(
            self.expected,
            'a',
            {
                'ttl': 61,
                'type': 'A',
                'value': '1.2.3.4',
                'octodns': {
                    'healthcheck': {},
                    'route53': {
                        'healthcheck': {
                            'measure_latency': True,
                            'request_interval': 10,
                            'failure_threshold': 3,
                        }
                    },
                },
            },
        )
        latency = provider._healthcheck_measure_latency(record)
        interval = provider._healthcheck_request_interval(record)
        threshold = provider._healthcheck_failure_threshold(record)
        self.assertTrue(latency)
        self.assertEqual(10, interval)
        self.assertEqual(3, threshold)

        record_default = Record.new(
            self.expected, 'a', {'ttl': 61, 'type': 'A', 'value': '1.2.3.4'}
        )
        latency = provider._healthcheck_measure_latency(record_default)
        interval = provider._healthcheck_request_interval(record_default)
        threshold = provider._healthcheck_failure_threshold(record_default)
        self.assertTrue(latency)
        self.assertEqual(10, interval)
        self.assertEqual(6, threshold)

        record = Record.new(
            self.expected,
            'a',
            {
                'ttl': 61,
                'type': 'A',
                'value': '1.2.3.4',
                'octodns': {
                    'healthcheck': {},
                    'route53': {
                        'healthcheck': {
                            'measure_latency': False,
                            'request_interval': 30,
                            'failure_threshold': 10,
                        }
                    },
                },
            },
        )
        latency = provider._healthcheck_measure_latency(record)
        interval = provider._healthcheck_request_interval(record)
        threshold = provider._healthcheck_failure_threshold(record)
        self.assertFalse(latency)
        self.assertEqual(30, interval)
        self.assertEqual(10, threshold)

        record_invalid = Record.new(
            self.expected,
            'a',
            {
                'ttl': 61,
                'type': 'A',
                'value': '1.2.3.4',
                'octodns': {
                    'healthcheck': {},
                    'route53': {'healthcheck': {'request_interval': 20}},
                },
            },
        )
        with self.assertRaises(Route53ProviderException):
            interval = provider._healthcheck_request_interval(record_invalid)

        record_invalid = Record.new(
            self.expected,
            'a',
            {
                'ttl': 61,
                'type': 'A',
                'value': '1.2.3.4',
                'octodns': {
                    'healthcheck': {},
                    'route53': {'healthcheck': {'failure_threshold': 0}},
                },
            },
        )
        with self.assertRaises(Route53ProviderException):
            threshold = provider._healthcheck_failure_threshold(record_invalid)

        record_invalid = Record.new(
            self.expected,
            'a',
            {
                'ttl': 61,
                'type': 'A',
                'value': '1.2.3.4',
                'octodns': {
                    'healthcheck': {},
                    'route53': {'healthcheck': {'failure_threshold': 1.1}},
                },
            },
        )
        with self.assertRaises(Route53ProviderException):
            threshold = provider._healthcheck_failure_threshold(record_invalid)

    def test_create_health_checks_provider_options(self):
        provider, stubber = self._get_stubbed_provider()

        health_check_config = {
            'Disabled': False,
            'EnableSNI': True,
            'Inverted': False,
            'FailureThreshold': 2,
            'FullyQualifiedDomainName': 'a.unit.tests',
            'IPAddress': '1.2.3.4',
            'MeasureLatency': False,
            'Port': 443,
            'RequestInterval': 30,
            'ResourcePath': '/_dns',
            'Type': 'HTTPS',
        }

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': [],
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        stubber.add_response(
            'create_health_check',
            {
                'HealthCheck': {
                    'Id': '42',
                    'CallerReference': self.caller_ref,
                    'HealthCheckConfig': health_check_config,
                    'HealthCheckVersion': 1,
                },
                'Location': 'http://url',
            },
            {'CallerReference': ANY, 'HealthCheckConfig': health_check_config},
        )
        stubber.add_response('change_tags_for_resource', {})
        stubber.add_response('change_tags_for_resource', {})

        record = Record.new(
            self.expected,
            'a',
            {
                'ttl': 61,
                'type': 'A',
                'value': '2.2.3.4',
                'dynamic': {
                    'pools': {'AF': {'values': [{'value': '1.2.3.4'}]}},
                    'rules': [{'pool': 'AF'}],
                },
                'octodns': {
                    'healthcheck': {},
                    'route53': {
                        'healthcheck': {
                            'measure_latency': False,
                            'request_interval': 30,
                            'failure_threshold': 2,
                        }
                    },
                },
            },
        )

        value = record.dynamic.pools['AF'].data['values'][0]['value']
        id = provider.get_health_check_id(record, value, 'obey', True)
        ml = provider.health_checks[id]['HealthCheckConfig']['MeasureLatency']
        ri = provider.health_checks[id]['HealthCheckConfig']['RequestInterval']
        self.assertFalse(ml)
        self.assertEqual(30, ri)

    def test_health_check_gc(self):
        provider, stubber = self._get_stubbed_provider()

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': self.health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        record = Record.new(
            self.expected,
            '',
            {
                'ttl': 61,
                'type': 'A',
                'values': ['2.2.3.4', '3.2.3.4'],
                'dynamic': {
                    'pools': {
                        'AF': {'values': [{'value': '4.2.3.4'}]},
                        'NA-US': {
                            'values': [
                                {'value': '5.2.3.4'},
                                {'value': '6.2.3.4'},
                            ]
                        },
                    },
                    'rules': [
                        {'pool': 'AF', 'geos': ['AF']},
                        {'pool': 'NA-US'},
                    ],
                },
            },
        )

        # gc no longer in_use records (directly)
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': '93'})
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': '44'})
        provider._gc_health_checks(
            record, [DummyR53Record('42'), DummyR53Record('43')]
        )
        stubber.assert_no_pending_responses()

        # gc through _mod_Create
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': '44'})
        change = Create(record)
        provider._mod_Create(change, 'z43', [])
        stubber.assert_no_pending_responses()

        # gc through _mod_Update
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': '44'})
        # first record is ignored for our purposes, we have to pass something
        change = Update(record, record)
        provider._mod_Create(change, 'z43', [])
        stubber.assert_no_pending_responses()

        # gc through _mod_Delete, expect 4 to go away, can't check order
        # b/c it's not deterministic
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': ANY})
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': ANY})
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': ANY})
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': ANY})
        change = Delete(record)
        provider._mod_Delete(change, 'z43', [])
        stubber.assert_no_pending_responses()

        # gc only AAAA, leave the A's alone
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': '45'})
        record = Record.new(
            self.expected,
            '',
            {
                'ttl': 61,
                'type': 'AAAA',
                'value': '2001:0db8:3c4d:0015:0000:0000:1a2f:1a4b',
            },
        )
        provider._gc_health_checks(record, [])
        stubber.assert_no_pending_responses()

    def test_health_check_gc_wildcard_vs_sibling(self):
        # Regression test for #140: a wildcard record's fqdn contains a
        # literal `*` which, prior to the fix, was interpolated straight
        # into the gc regex and interpreted as a quantifier rather than a
        # literal character. That meant the wildcard's own stale health
        # checks were never matched (never gc'd, a permanent leak) while a
        # same-name non-wildcard sibling's in-use health checks *were*
        # matched and deleted (breaking its failover).
        provider, stubber = self._get_stubbed_provider()

        wildcard_fqdn = '*.foo.unit.tests.'
        sibling_fqdn = 'foo.unit.tests.'

        wild_prefix = _healthcheck_ref_prefix(
            Route53Provider.HEALTH_CHECK_VERSION, 'A', wildcard_fqdn
        )
        sibling_prefix = _healthcheck_ref_prefix(
            Route53Provider.HEALTH_CHECK_VERSION, 'A', sibling_fqdn
        )

        health_check_config = {
            'Disabled': False,
            'EnableSNI': True,
            'Inverted': False,
            'Type': 'HTTPS',
            'FullyQualifiedDomainName': 'unit.tests',
            'IPAddress': '4.2.3.4',
            'ResourcePath': '/_dns',
            'Port': 443,
            'MeasureLatency': True,
            'RequestInterval': 10,
            'FailureThreshold': 6,
        }
        health_checks = [
            {
                'Id': 'wild-stale-id',
                'CallerReference': f'{wild_prefix}:wild-stale',
                'HealthCheckConfig': health_check_config,
                'HealthCheckVersion': 2,
            },
            {
                'Id': 'wild-in-use-id',
                'CallerReference': f'{wild_prefix}:wild-in-use',
                'HealthCheckConfig': health_check_config,
                'HealthCheckVersion': 2,
            },
            {
                'Id': 'sibling-in-use-id',
                'CallerReference': f'{sibling_prefix}:sibling-in-use',
                'HealthCheckConfig': health_check_config,
                'HealthCheckVersion': 2,
            },
        ]
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        wildcard_record = Record.new(
            self.expected, '*.foo', {'ttl': 61, 'type': 'A', 'value': '2.2.3.4'}
        )

        # only the wildcard's own stale health check should be deleted, its
        # in-use one and the sibling's in-use one must be left alone
        stubber.add_response(
            'delete_health_check', {}, {'HealthCheckId': 'wild-stale-id'}
        )
        provider._gc_health_checks(
            wildcard_record, [DummyR53Record('wild-in-use-id')]
        )
        stubber.assert_no_pending_responses()

        # gc'ing the sibling only ever touches its own health checks
        sibling_record = Record.new(
            self.expected, 'foo', {'ttl': 61, 'type': 'A', 'value': '2.2.3.4'}
        )
        provider._gc_health_checks(
            sibling_record, [DummyR53Record('sibling-in-use-id')]
        )
        stubber.assert_no_pending_responses()

    def test_delete_wildcard_dynamic_uses_live_health_check_ids(self):
        # Deleting a wildcard dynamic record must send the live value rrsets,
        # health check ids included, back to Route53. The wildcard's name is
        # returned octal escaped (`\052`) so it used to never match, we'd fall
        # back to building the rrsets ourselves and those wouldn't have a
        # health check id when it couldn't be found, e.g. the record from
        # populate doesn't have the non-default healthcheck config it was
        # created with or the health check was already gone, and Route53 would
        # reject the delete as not matching the current values.
        provider, stubber = self._get_stubbed_provider()
        # no health checks to be found
        provider._health_checks = {}

        # what populate gives us, note no octodns.healthcheck config
        record = Record.new(
            self.expected,
            '*.foo',
            {
                'dynamic': {
                    'pools': {
                        'primary': {
                            'values': [
                                {'value': '1.1.1.1', 'status': 'obey'},
                                {'value': '8.8.8.8', 'status': 'obey'},
                            ]
                        }
                    },
                    'rules': [{'pool': 'primary'}],
                },
                'ttl': 61,
                'type': 'A',
                'values': ['1.1.1.1', '8.8.8.8'],
            },
        )

        live = [
            {
                'HealthCheckId': f'hc-{i}',
                'Name': '_octodns-primary-value.\\052.foo.unit.tests.',
                'ResourceRecords': [{'Value': value}],
                'SetIdentifier': f'primary-{i:03d}',
                'TTL': 61,
                'Type': 'A',
                'Weight': 1,
            }
            for i, value in enumerate(('1.1.1.1', '8.8.8.8'))
        ]

        mods = provider._mod_Delete(Delete(record), 'z43', live)

        value_mods = [
            m
            for m in mods
            if m['ResourceRecordSet']
            .get('SetIdentifier', '')
            .startswith('primary-0')
        ]
        self.assertEqual(
            [
                {'Action': 'DELETE', 'ResourceRecordSet': live[0]},
                {'Action': 'DELETE', 'ResourceRecordSet': live[1]},
            ],
            sorted(
                value_mods,
                key=lambda m: m['ResourceRecordSet']['SetIdentifier'],
            ),
        )
        stubber.assert_no_pending_responses()

    def test_health_check_gc_long_fqdn(self):
        # Regression test for the hashing-related gc gap found while fixing
        # #140: for long fqdns _healthcheck_ref_prefix hashes the fqdn
        # rather than embedding it directly, so gc has to build its
        # matching prefix the same way rather than matching on the raw
        # fqdn, or it'll never find (and thus never clean up) those health
        # checks.
        provider, stubber = self._get_stubbed_provider()

        long_fqdn = (
            'this-is-a-very-longggggggg-record-for-testing-purposes.'
            'unit.tests.'
        )
        prefix = _healthcheck_ref_prefix(
            Route53Provider.HEALTH_CHECK_VERSION, 'A', long_fqdn
        )
        # the prefix should have been hashed, not the raw fqdn
        self.assertNotIn(long_fqdn, prefix)

        health_check_config = {
            'Disabled': False,
            'EnableSNI': True,
            'Inverted': False,
            'Type': 'HTTPS',
            'FullyQualifiedDomainName': 'unit.tests',
            'IPAddress': '4.2.3.4',
            'ResourcePath': '/_dns',
            'Port': 443,
            'MeasureLatency': True,
            'RequestInterval': 10,
            'FailureThreshold': 6,
        }
        health_checks = [
            {
                'Id': 'long-stale-id',
                'CallerReference': f'{prefix}:long-stale',
                'HealthCheckConfig': health_check_config,
                'HealthCheckVersion': 2,
            }
        ]
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        record = Record.new(
            self.expected,
            'this-is-a-very-longggggggg-record-for-testing-purposes',
            {'ttl': 61, 'type': 'A', 'value': '2.2.3.4'},
        )
        self.assertEqual(long_fqdn, record.fqdn)

        stubber.add_response(
            'delete_health_check', {}, {'HealthCheckId': 'long-stale-id'}
        )
        provider._gc_health_checks(record, [])
        stubber.assert_no_pending_responses()

    def test_legacy_health_check_gc(self):
        provider, stubber = self._get_stubbed_provider()

        old_caller_ref = '0000:A:3333'
        health_checks = [
            {
                'Id': '42',
                'CallerReference': self.caller_ref,
                'HealthCheckConfig': {
                    'Disabled': False,
                    'EnableSNI': True,
                    'Inverted': False,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'unit.tests',
                    'IPAddress': '4.2.3.4',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                    'FailureThreshold': 6,
                },
                'HealthCheckVersion': 2,
            },
            {
                'Id': '43',
                'CallerReference': old_caller_ref,
                'HealthCheckConfig': {
                    'Disabled': False,
                    'EnableSNI': True,
                    'Inverted': False,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'unit.tests',
                    'IPAddress': '4.2.3.4',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                    'FailureThreshold': 6,
                },
                'HealthCheckVersion': 2,
            },
            {
                'Id': '44',
                'CallerReference': old_caller_ref,
                'HealthCheckConfig': {
                    'Disabled': False,
                    'EnableSNI': True,
                    'Inverted': False,
                    'Type': 'HTTPS',
                    'FullyQualifiedDomainName': 'other.unit.tests',
                    'IPAddress': '4.2.3.4',
                    'ResourcePath': '/_dns',
                    'Type': 'HTTPS',
                    'Port': 443,
                    'MeasureLatency': True,
                    'RequestInterval': 10,
                    'FailureThreshold': 6,
                },
                'HealthCheckVersion': 2,
            },
        ]

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        # No changes to the record itself
        record = Record.new(
            self.expected,
            '',
            {'ttl': 61, 'type': 'A', 'values': ['2.2.3.4', '3.2.3.4']},
        )

        # Expect to delete the legacy hc for our record, but not touch the new
        # one or the other legacy record
        stubber.add_response('delete_health_check', {}, {'HealthCheckId': '43'})

        provider._gc_health_checks(record, [DummyR53Record('42')])
        stubber.assert_no_pending_responses()

    def test_no_extra_changes(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'}
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        # empty is empty
        desired = Zone('unit.tests.', [])
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual([], extra)
        stubber.assert_no_pending_responses()

        # single record w/o geo is empty
        desired = Zone('unit.tests.', [])
        record = Record.new(
            desired, 'a', {'ttl': 30, 'type': 'A', 'value': '1.2.3.4'}
        )
        desired.add_record(record)
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual([], extra)
        stubber.assert_no_pending_responses()

        # short-circuit for unknown zone
        other = Zone('other.tests.', [])
        extra = provider._extra_changes(desired=other, changes=[])
        self.assertEqual([], extra)
        stubber.assert_no_pending_responses()

    def test_no_changes_with_get_zones_by_name(self):
        provider, stubber = (
            self._get_stubbed_get_zones_by_name_enabled_provider()
        )

        list_hosted_zones_by_name_resp_1 = {
            'HostedZones': [
                {
                    'Id': 'z42',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                }
            ],
            'DNSName': 'unit.tests.',
            'HostedZoneId': 'z42',
            'IsTruncated': False,
            'MaxItems': 'string',
        }

        list_hosted_zones_by_name_resp_2 = {
            'HostedZones': [
                {
                    'Id': 'z43',
                    'Name': 'unit2.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                }
            ],
            'DNSName': 'unit2.tests.',
            'HostedZoneId': 'z43',
            'IsTruncated': False,
            'MaxItems': 'string',
        }

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp_1,
            {'DNSName': 'unit.tests.', 'MaxItems': '100'},
        )

        # empty is empty
        desired = Zone('unit.tests.', [])
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual([], extra)
        stubber.assert_no_pending_responses()

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp_2,
            {'DNSName': 'unit2.tests.', 'MaxItems': '100'},
        )

        # empty is empty
        desired = Zone('unit2.tests.', [])
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual([], extra)
        stubber.assert_no_pending_responses()

    def test_zone_not_found_get_zones_by_name(self):
        provider, stubber = (
            self._get_stubbed_get_zones_by_name_enabled_provider()
        )

        list_hosted_zones_by_name_resp = {
            'HostedZones': [
                {
                    'Id': 'z43',
                    'Name': 'bad.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                }
            ],
            'DNSName': 'unit.tests.',
            'HostedZoneId': 'z42',
            'IsTruncated': False,
            'MaxItems': 'string',
        }

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp,
            {'DNSName': 'unit.tests.', 'MaxItems': '100'},
        )

        # empty is empty
        desired = Zone('unit.tests.', [])
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual([], extra)
        stubber.assert_no_pending_responses()

    def test_get_zones_by_name_mutiple_zone_exists(self):
        provider, stubber = (
            self._get_stubbed_get_zones_by_name_enabled_provider()
        )

        list_hosted_zones_by_name_resp = {
            'HostedZones': [
                {
                    'Id': 'z42',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                },
                {
                    'Id': 'z43',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': True},
                    'ResourceRecordSetCount': 123,
                },
            ],
            'DNSName': 'unit.tests.',
            'HostedZoneId': 'z42',
            'IsTruncated': False,
            'MaxItems': 'string',
        }

        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': 'a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                }
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp,
            {'DNSName': 'unit.tests.', 'MaxItems': '100'},
        )

        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )

        with self.assertRaises(Route53ProviderException):
            provider.plan(self.expected)

    def test_plan_apply_with_get_zones_by_name_zone_not_exists(self):
        provider, stubber = (
            self._get_stubbed_get_zones_by_name_enabled_provider()
        )

        # this is an empty response
        # zone name not found
        list_hosted_zones_by_name_resp = {
            'HostedZones': [],
            'DNSName': 'unit.tests.',
            'HostedZoneId': 'z42',
            'IsTruncated': False,
            'MaxItems': 'string',
        }

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp,
            {'DNSName': 'unit.tests.', 'MaxItems': '100'},
        )

        plan = provider.plan(self.expected)
        self.assertEqual(13, len(plan.changes))

        create_hosted_zone_resp = {
            'HostedZone': {
                'Name': 'unit.tests.',
                'Id': 'z42',
                'CallerReference': 'abc',
            },
            'ChangeInfo': {
                'Id': 'a12',
                'Status': 'PENDING',
                'SubmittedAt': '2017-01-29T01:02:03Z',
                'Comment': 'hrm',
            },
            'DelegationSet': {
                'Id': 'b23',
                'CallerReference': 'blip',
                'NameServers': ['n12.unit.tests.'],
            },
            'Location': 'us-east-1',
        }
        stubber.add_response(
            'create_hosted_zone',
            create_hosted_zone_resp,
            {'Name': 'unit.tests.', 'CallerReference': ANY},
        )

        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': 'a.unit.tests.',
                    'Type': 'A',
                    'GeoLocation': {'ContinentCode': 'NA'},
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                }
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': self.health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'id',
                    'Status': 'PENDING',
                    'SubmittedAt': '2017-01-29T01:02:03Z',
                }
            },
            {'HostedZoneId': 'z42', 'ChangeBatch': ANY},
        )

        self.assertEqual(13, provider.apply(plan))
        stubber.assert_no_pending_responses()

    def test_plan_apply_with_get_zones_by_name_zone_exists(self):
        provider, stubber = (
            self._get_stubbed_get_zones_by_name_enabled_provider()
        )

        list_hosted_zones_by_name_resp = {
            'HostedZones': [
                {
                    'Id': 'z42',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'Comment': 'string', 'PrivateZone': False},
                    'ResourceRecordSetCount': 123,
                }
            ],
            'DNSName': 'unit.tests.',
            'HostedZoneId': 'z42',
            'IsTruncated': False,
            'MaxItems': 'string',
        }

        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': 'a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                }
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }

        stubber.add_response(
            'list_hosted_zones_by_name',
            list_hosted_zones_by_name_resp,
            {'DNSName': 'unit.tests.', 'MaxItems': '100'},
        )

        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )

        plan = provider.plan(self.expected)
        self.assertEqual(14, len(plan.changes))

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': self.health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'id',
                    'Status': 'PENDING',
                    'SubmittedAt': '2017-01-29T01:02:03Z',
                }
            },
            {'HostedZoneId': 'z42', 'ChangeBatch': ANY},
        )

        self.assertEqual(14, provider.apply(plan))
        stubber.assert_no_pending_responses()

    def test_extra_change_no_health_check(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'}
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        # record with dyanmic and no health check returns change
        desired = Zone('unit.tests.', [])
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {'NA': {'values': [{'value': '2.2.3.4'}]}},
                    'rules': [{'pool': 'NA'}],
                },
            },
        )
        desired.add_record(record)
        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': '_octodns-default-pool.a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '1.2.3.4'}],
                    'TTL': 61,
                },
                {
                    'Name': '_octodns-na-value.a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                },
                {
                    'AliasTarget': {
                        'DNSName': '_octodns-default-pool.a.unit.tests.',
                        'EvaluateTargetHealth': True,
                        'HostedZoneId': 'Z2',
                    },
                    'Failover': 'SECONDARY',
                    'Name': '_octodns-na-pool.unit.tests.',
                    'SetIdentifier': 'us-na-Secondary-default',
                    'Type': 'A',
                },
                {
                    'AliasTarget': {
                        'DNSName': '_octodns-na-value.a.unit.tests.',
                        'EvaluateTargetHealth': True,
                        'HostedZoneId': 'Z2',
                    },
                    'Failover': 'PRIMARY',
                    'Name': '_octodns-na-pool.unit.tests.',
                    'SetIdentifier': 'us-na-Primary',
                    'Type': 'A',
                },
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(1, len(extra))
        stubber.assert_no_pending_responses()

    def test_extra_change_has_wrong_health_check(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'}
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        # record with dyanmix and no health check returns change
        desired = Zone('unit.tests.', [])
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {'NA': {'values': [{'value': '2.2.3.4'}]}},
                    'rules': [{'pool': 'NA'}],
                },
            },
        )
        desired.add_record(record)
        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': '_octodns-default-pool.a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '1.2.3.4'}],
                    'TTL': 61,
                },
                {
                    'Name': '_octodns-na-value.a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                    'HealthCheckId': '42',
                },
                {
                    'AliasTarget': {
                        'DNSName': '_octodns-default-pool.a.unit.tests.',
                        'EvaluateTargetHealth': True,
                        'HostedZoneId': 'Z2',
                    },
                    'Failover': 'SECONDARY',
                    'Name': '_octodns-na-pool.unit.tests.',
                    'SetIdentifier': 'us-na-Secondary-default',
                    'Type': 'A',
                },
                {
                    'AliasTarget': {
                        'DNSName': '_octodns-na-value.a.unit.tests.',
                        'EvaluateTargetHealth': True,
                        'HostedZoneId': 'Z2',
                    },
                    'Failover': 'PRIMARY',
                    'Name': '_octodns-na-pool.unit.tests.',
                    'SetIdentifier': 'us-na-Primary',
                    'Type': 'A',
                },
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': [
                    {
                        'Id': '42',
                        'CallerReference': 'foo',
                        'HealthCheckConfig': {
                            'Disabled': False,
                            'EnableSNI': True,
                            'Inverted': False,
                            'Type': 'HTTPS',
                            'FullyQualifiedDomainName': 'a.unit.tests',
                            'IPAddress': '2.2.3.4',
                            'ResourcePath': '/_dns',
                            'Type': 'HTTPS',
                            'Port': 443,
                            'MeasureLatency': True,
                            'RequestInterval': 10,
                            'FailureThreshold': 6,
                        },
                        'HealthCheckVersion': 2,
                    }
                ],
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(1, len(extra))
        stubber.assert_no_pending_responses()

        for change in (Create(record), Update(record, record), Delete(record)):
            extra = provider._extra_changes(desired=desired, changes=[change])
            self.assertEqual(0, len(extra))
            stubber.assert_no_pending_responses()

    def test_extra_change_has_health_check(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'}
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        # record with geo and no health check returns change
        desired = Zone('unit.tests.', [])
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {'NA': {'values': [{'value': '2.2.3.4'}]}},
                    'rules': [{'pool': 'NA'}],
                },
            },
        )
        desired.add_record(record)
        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    'Name': '_octodns-default-pool.a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '1.2.3.4'}],
                    'TTL': 61,
                },
                {
                    'Name': '_octodns-na-value.a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                    'HealthCheckId': '42',
                },
                {
                    'AliasTarget': {
                        'DNSName': '_octodns-default-pool.a.unit.tests.',
                        'EvaluateTargetHealth': True,
                        'HostedZoneId': 'Z2',
                    },
                    'Failover': 'SECONDARY',
                    'Name': '_octodns-na-pool.unit.tests.',
                    'SetIdentifier': 'us-na-Secondary-default',
                    'Type': 'A',
                },
                {
                    'AliasTarget': {
                        'DNSName': '_octodns-na-value.a.unit.tests.',
                        'EvaluateTargetHealth': True,
                        'HostedZoneId': 'Z2',
                    },
                    'Failover': 'PRIMARY',
                    'Name': '_octodns-na-pool.unit.tests.',
                    'SetIdentifier': 'us-na-Primary',
                    'Type': 'A',
                },
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': [
                    {
                        'Id': '42',
                        'CallerReference': self.caller_ref,
                        'HealthCheckConfig': {
                            'Disabled': False,
                            'EnableSNI': True,
                            'Inverted': False,
                            'Type': 'HTTPS',
                            'FullyQualifiedDomainName': 'a.unit.tests',
                            'IPAddress': '2.2.3.4',
                            'ResourcePath': '/_dns',
                            'Type': 'HTTPS',
                            'Port': 443,
                            'MeasureLatency': True,
                            'RequestInterval': 10,
                            'FailureThreshold': 6,
                        },
                        'HealthCheckVersion': 2,
                    }
                ],
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(0, len(extra))
        stubber.assert_no_pending_responses()

        # change b/c of healthcheck path
        record.octodns['healthcheck'] = {'path': '/_ready'}
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(1, len(extra))
        stubber.assert_no_pending_responses()

    def test_extra_change_dynamic_has_health_check(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'}
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        # record with geo and no health check returns change
        desired = Zone('unit.tests.', [])
        record = Record.new(
            desired,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.2.3.4',
                'dynamic': {
                    'pools': {'one': {'values': [{'value': '2.2.3.4'}]}},
                    'rules': [{'pool': 'one'}],
                },
            },
        )
        desired.add_record(record)
        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    # Not dynamic value and other name
                    'Name': 'unit.tests.',
                    'Type': 'A',
                    'GeoLocation': {'CountryCode': '*'},
                    'ResourceRecords': [{'Value': '1.2.3.4'}],
                    'TTL': 61,
                    # All the non-matches have a different Id so we'll fail if they
                    # match
                    'HealthCheckId': '33',
                },
                {
                    # Not dynamic value, matching name, other type
                    'Name': 'a.unit.tests.',
                    'Type': 'AAAA',
                    'ResourceRecords': [
                        {'Value': '2001:0db8:3c4d:0015:0000:0000:1a2f:1a4b'}
                    ],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # default value pool
                    'Name': '_octodns-default-value.a.unit.tests.',
                    'Type': 'A',
                    'GeoLocation': {'CountryCode': '*'},
                    'ResourceRecords': [{'Value': '1.2.3.4'}],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # different record
                    'Name': '_octodns-two-value.other.unit.tests.',
                    'Type': 'A',
                    'GeoLocation': {'CountryCode': '*'},
                    'ResourceRecords': [{'Value': '1.2.3.4'}],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # same everything, but different type
                    'Name': '_octodns-one-value.a.unit.tests.',
                    'Type': 'AAAA',
                    'ResourceRecords': [
                        {'Value': '2001:0db8:3c4d:0015:0000:0000:1a2f:1a4b'}
                    ],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # same everything, sub
                    'Name': '_octodns-one-value.sub.a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '1.2.3.4'}],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # match
                    'Name': '_octodns-one-value.a.unit.tests.',
                    'Type': 'A',
                    'ResourceRecords': [{'Value': '2.2.3.4'}],
                    'TTL': 61,
                    'HealthCheckId': '42',
                },
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )
        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': [
                    {
                        'Id': '42',
                        'CallerReference': self.caller_ref,
                        'HealthCheckConfig': {
                            'Disabled': False,
                            'EnableSNI': True,
                            'Inverted': False,
                            'Type': 'HTTPS',
                            'FullyQualifiedDomainName': 'a.unit.tests',
                            'IPAddress': '2.2.3.4',
                            'ResourcePath': '/_dns',
                            'Type': 'HTTPS',
                            'Port': 443,
                            'MeasureLatency': True,
                            'RequestInterval': 10,
                            'FailureThreshold': 6,
                        },
                        'HealthCheckVersion': 2,
                    }
                ],
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(0, len(extra))
        stubber.assert_no_pending_responses()

        # change b/c of healthcheck path
        record.octodns['healthcheck'] = {'path': '/_ready'}
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(1, len(extra))
        stubber.assert_no_pending_responses()

        # change b/c of healthcheck host
        record.octodns['healthcheck'] = {'host': 'foo.bar.io'}
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(1, len(extra))
        stubber.assert_no_pending_responses()

    def test_extra_change_dyamic_status_up(self):
        provider, stubber = self._get_stubbed_provider()

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            'a',
            {
                'ttl': 30,
                'type': 'A',
                'value': '1.1.1.1',
                'dynamic': {
                    'pools': {
                        'one': {
                            'values': [{'status': 'up', 'value': '1.2.3.4'}]
                        }
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )

        # status up and no health check so we're good
        rrset = {'ResourceRecords': [{'Value': '1.2.3.4'}]}
        statuses = {'1.2.3.4': 'up'}
        self.assertFalse(
            provider._extra_changes_update_needed(record, rrset, statuses)
        )

        # status up and has a health check so update needed
        rrset = {
            'ResourceRecords': [{'Value': '1.2.3.4'}],
            'HealthCheckId': 'foo',
        }
        statuses = {'1.2.3.4': 'up'}
        self.assertTrue(
            provider._extra_changes_update_needed(record, rrset, statuses)
        )

    def test_extra_change_dynamic_has_health_check_cname(self):
        provider, stubber = self._get_stubbed_provider()

        list_hosted_zones_resp = {
            'HostedZones': [
                {'Name': 'unit.tests.', 'Id': 'z42', 'CallerReference': 'abc'}
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        # record with geo and no health check returns change
        desired = Zone('unit.tests.', [])
        record = Record.new(
            desired,
            'cname',
            {
                'ttl': 30,
                'type': 'CNAME',
                'value': 'cname.unit.tests.',
                'dynamic': {
                    'pools': {
                        'one': {'values': [{'value': 'one.cname.unit.tests.'}]}
                    },
                    'rules': [{'pool': 'one'}],
                },
            },
        )
        desired.add_record(record)
        list_resource_record_sets_resp = {
            'ResourceRecordSets': [
                {
                    # Not dynamic value and other name
                    'Name': 'unit.tests.',
                    'Type': 'CNAME',
                    'GeoLocation': {'CountryCode': '*'},
                    'ResourceRecords': [{'Value': 'cname.unit.tests.'}],
                    'TTL': 61,
                    # All the non-matches have a different Id so we'll fail if they
                    # match
                    'HealthCheckId': '33',
                },
                {
                    # Not dynamic value, matching name, other type
                    'Name': 'cname.unit.tests.',
                    'Type': 'AAAA',
                    'ResourceRecords': [
                        {'Value': '2001:0db8:3c4d:0015:0000:0000:1a2f:1a4b'}
                    ],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # default value pool
                    'Name': '_octodns-default-value.cname.unit.tests.',
                    'Type': 'CNAME',
                    'GeoLocation': {'CountryCode': '*'},
                    'ResourceRecords': [{'Value': 'cname.unit.tests.'}],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # different record
                    'Name': '_octodns-two-value.other.unit.tests.',
                    'Type': 'CNAME',
                    'GeoLocation': {'CountryCode': '*'},
                    'ResourceRecords': [{'Value': 'cname.unit.tests.'}],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # same everything, but different type
                    'Name': '_octodns-one-value.cname.unit.tests.',
                    'Type': 'AAAA',
                    'ResourceRecords': [
                        {'Value': '2001:0db8:3c4d:0015:0000:0000:1a2f:1a4b'}
                    ],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # same everything, sub
                    'Name': '_octodns-one-value.sub.cname.unit.tests.',
                    'Type': 'CNAME',
                    'ResourceRecords': [{'Value': 'cname.unit.tests.'}],
                    'TTL': 61,
                    'HealthCheckId': '33',
                },
                {
                    # match
                    'Name': '_octodns-one-value.cname.unit.tests.',
                    'Type': 'CNAME',
                    'ResourceRecords': [{'Value': 'one.cname.unit.tests.'}],
                    'TTL': 61,
                    'HealthCheckId': '42',
                },
            ],
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response(
            'list_resource_record_sets',
            list_resource_record_sets_resp,
            {'HostedZoneId': 'z42'},
        )

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': [
                    {
                        'Id': '42',
                        'CallerReference': self.caller_ref,
                        'HealthCheckConfig': {
                            'Disabled': False,
                            'EnableSNI': True,
                            'Inverted': False,
                            'Type': 'HTTPS',
                            'FullyQualifiedDomainName': 'one.cname.unit.tests.',
                            'ResourcePath': '/_dns',
                            'Type': 'HTTPS',
                            'Port': 443,
                            'MeasureLatency': True,
                            'RequestInterval': 10,
                            'FailureThreshold': 6,
                        },
                        'HealthCheckVersion': 2,
                    }
                ],
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(0, len(extra))
        stubber.assert_no_pending_responses()

        # change b/c of healthcheck path
        record.octodns['healthcheck'] = {'path': '/_ready'}
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(1, len(extra))
        stubber.assert_no_pending_responses()

        # no change b/c healthcheck host ignored for dynamic cname
        record.octodns['healthcheck'] = {'host': 'foo.bar.io'}
        extra = provider._extra_changes(desired=desired, changes=[])
        self.assertEqual(0, len(extra))
        stubber.assert_no_pending_responses()

    def _get_test_plan(self, max_changes):
        provider = Route53Provider('test', 'abc', '123', max_changes)

        # Use the stubber
        stubber = Stubber(provider._conn)
        stubber.activate()

        got = Zone('unit.tests.', [])

        list_hosted_zones_resp = {
            'HostedZones': [],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        stubber.add_response('list_hosted_zones', list_hosted_zones_resp, {})

        create_hosted_zone_resp = {
            'HostedZone': {
                'Name': 'unit.tests.',
                'Id': 'z42',
                'CallerReference': 'abc',
            },
            'ChangeInfo': {
                'Id': 'a12',
                'Status': 'PENDING',
                'SubmittedAt': '2017-01-29T01:02:03Z',
                'Comment': 'hrm',
            },
            'DelegationSet': {
                'Id': 'b23',
                'CallerReference': 'blip',
                'NameServers': ['n12.unit.tests.'],
            },
            'Location': 'us-east-1',
        }
        stubber.add_response(
            'create_hosted_zone',
            create_hosted_zone_resp,
            {'Name': got.name, 'CallerReference': ANY},
        )

        stubber.add_response(
            'list_health_checks',
            {
                'HealthChecks': self.health_checks,
                'IsTruncated': False,
                'MaxItems': '100',
                'Marker': '',
            },
        )

        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'id',
                    'Status': 'PENDING',
                    'SubmittedAt': '2017-01-29T01:02:03Z',
                }
            },
            {'HostedZoneId': 'z42', 'ChangeBatch': ANY},
        )

        plan = provider.plan(self.expected)

        # filtering out the root NS here b/c all of these tests predated
        # support for it and accounting for it will require significant
        # rejiggering of the tests (it's not important to what's being tested)
        plan.changes = [
            c for c in plan.changes if c.new._type != 'NS' or c.new.name != ''
        ]

        return provider, plan

    # _get_test_plan() returns a plan with 11 modifications, 17 RRs

    @patch('octodns_route53.Route53Provider._load_records')
    @patch('octodns_route53.Route53Provider._really_apply')
    def test_apply_1(self, really_apply_mock, _):
        # 18 RRs with max of 19 should only get applied in one call
        provider, plan = self._get_test_plan(20)
        provider.apply(plan)
        really_apply_mock.assert_called_once()

    @patch('octodns_route53.Route53Provider._load_records')
    @patch('octodns_route53.Route53Provider._really_apply')
    def test_apply_2(self, really_apply_mock, _):
        # 18 RRs with max of 17 should only get applied in two calls
        provider, plan = self._get_test_plan(18)
        provider.apply(plan)
        self.assertEqual(2, really_apply_mock.call_count)

    @patch('octodns_route53.Route53Provider._load_records')
    @patch('octodns_route53.Route53Provider._really_apply')
    def test_apply_3(self, really_apply_mock, _):
        # with a max of seven modifications, three calls
        provider, plan = self._get_test_plan(7)
        provider.apply(plan)
        self.assertEqual(4, really_apply_mock.call_count)

    @patch('octodns_route53.Route53Provider._load_records')
    @patch('octodns_route53.Route53Provider._really_apply')
    def test_apply_4(self, really_apply_mock, _):
        # with a max of 11 modifications, two calls
        provider, plan = self._get_test_plan(11)
        provider.apply(plan)
        self.assertEqual(2, really_apply_mock.call_count)

    @patch('octodns_route53.Route53Provider._load_records')
    @patch('octodns_route53.Route53Provider._really_apply')
    def test_apply_bad(self, really_apply_mock, _):
        # with a max of 1 modifications, fail
        provider, plan = self._get_test_plan(1)
        with self.assertRaises(Exception) as ctx:
            provider.apply(plan)
        self.assertTrue('modifications' in str(ctx.exception))

    def test_semicolon_fixup(self):
        provider = Route53Provider('test', 'abc', '123')

        self.assertEqual(
            {
                'type': 'TXT',
                'ttl': 30,
                'values': ['abcd\\; ef\\;g', 'hij\\; klm\\;n'],
            },
            provider._data_for_quoted(
                {
                    'ResourceRecords': [
                        {'Value': '"abcd; ef;g"'},
                        {'Value': '"hij\\; klm\\;n"'},
                    ],
                    'TTL': 30,
                    'Type': 'TXT',
                }
            ),
        )

    def test_client_max_attempts(self):
        provider = Route53Provider('test', 'abc', '123', client_max_attempts=42)
        # NOTE: this will break if boto ever changes the impl details...
        # Only check the attempts, the default retry mode varies across
        # botocore versions.
        self.assertEqual(
            43, provider._conn._client_config.retries['total_max_attempts']
        )

    def test_data_for_dynamic(self):
        provider = Route53Provider('test', 'abc', '123')
        provider._health_checks = dynamic_health_checks

        data = provider._data_for_dynamic('', 'A', dynamic_rrsets)
        self.assertEqual(dynamic_record_data, data)

    @patch('octodns_route53.Route53Provider._get_zone_id')
    @patch('octodns_route53.Route53Provider._load_records')
    def test_dynamic_populate(self, load_records_mock, get_zone_id_mock):
        provider = Route53Provider('test', 'abc', '123')
        provider._health_checks = {}

        get_zone_id_mock.side_effect = ['z44']
        load_records_mock.side_effect = [dynamic_rrsets]

        got = Zone('unit.tests.', [])
        provider.populate(got)

        self.assertEqual(1, len(got.records))
        record = list(got.records)[0]
        self.assertEqual('', record.name)
        self.assertEqual('A', record._type)
        self.assertEqual(['1.1.2.1', '1.1.2.2'], record.values)
        self.assertTrue(record.dynamic)

        self.assertEqual(
            {
                'ap-southeast-1': {
                    'fallback': 'us-east-1',
                    'values': [
                        {'weight': 2, 'value': '1.4.1.1', 'status': 'up'},
                        {'weight': 2, 'value': '1.4.1.2', 'status': 'up'},
                    ],
                },
                'eu-central-1': {
                    'fallback': 'us-east-1',
                    'values': [
                        {'weight': 1, 'value': '1.3.1.1', 'status': 'up'},
                        {'weight': 1, 'value': '1.3.1.2', 'status': 'up'},
                    ],
                },
                'us-east-1': {
                    'fallback': None,
                    'values': [
                        {'weight': 1, 'value': '1.5.1.1', 'status': 'up'},
                        {'weight': 1, 'value': '1.5.1.2', 'status': 'up'},
                    ],
                },
            },
            {k: v.data for k, v in record.dynamic.pools.items()},
        )

        self.assertEqual(
            [
                {'geos': ['AS-CN', 'AS-JP'], 'pool': 'ap-southeast-1'},
                {'geos': ['EU', 'NA-US-FL'], 'pool': 'eu-central-1'},
                {'pool': 'us-east-1'},
            ],
            [r.data for r in record.dynamic.rules],
        )

    def test_data_for_dynamic_subnets(self):
        provider = Route53Provider('test', 'abc', '123')
        provider._health_checks = {}
        provider._cidr_collections = {
            'col-1234': {'0d6919570ce514c0': ['10.0.0.0/8', '172.16.0.0/12']}
        }

        data = provider._data_for_dynamic('', 'A', dynamic_subnet_rrsets)
        self.assertEqual('A', data['type'])
        self.assertEqual(60, data['ttl'])
        self.assertEqual(['1.1.2.1', '1.1.2.2'], data['values'])

        # Check pools
        self.assertEqual(
            {'weight': 1, 'value': '10.0.0.1', 'status': 'up'},
            data['dynamic']['pools']['internal']['values'][0],
        )
        self.assertEqual(
            {'weight': 1, 'value': '2.2.2.2', 'status': 'up'},
            data['dynamic']['pools']['external']['values'][0],
        )

        # Check rules
        rules = data['dynamic']['rules']
        self.assertEqual(2, len(rules))
        self.assertEqual(
            {'pool': 'internal', 'subnets': ['10.0.0.0/8', '172.16.0.0/12']},
            rules[0],
        )
        self.assertEqual({'pool': 'external'}, rules[1])

    @patch('octodns_route53.Route53Provider._get_zone_id')
    @patch('octodns_route53.Route53Provider._load_records')
    def test_dynamic_subnet_populate(self, load_records_mock, get_zone_id_mock):
        provider = Route53Provider('test', 'abc', '123')
        provider._health_checks = {}
        provider._cidr_collections = {
            'col-1234': {'0d6919570ce514c0': ['10.0.0.0/8', '172.16.0.0/12']}
        }

        get_zone_id_mock.side_effect = ['z44']
        load_records_mock.side_effect = [dynamic_subnet_rrsets]

        got = Zone('unit.tests.', [])
        provider.populate(got)

        self.assertEqual(1, len(got.records))
        record = list(got.records)[0]
        self.assertEqual('', record.name)
        self.assertEqual('A', record._type)
        self.assertTrue(record.dynamic)

        # Verify subnet rule
        rules = [r.data for r in record.dynamic.rules]
        self.assertEqual(
            {'pool': 'internal', 'subnets': ['10.0.0.0/8', '172.16.0.0/12']},
            rules[0],
        )
        # Verify default rule
        self.assertEqual({'pool': 'external'}, rules[1])

    def test_cidr_location_name(self):
        self.assertEqual('octodns', Route53Provider._CIDR_COLLECTION_NAME)
        # Deterministic
        h = Route53Provider._cidr_location_name(['10.0.0.0/8'])
        self.assertEqual(h, Route53Provider._cidr_location_name(['10.0.0.0/8']))
        # 16-char hex
        self.assertEqual(16, len(h))
        # Order-independent
        self.assertEqual(
            Route53Provider._cidr_location_name(
                ['172.16.0.0/12', '10.0.0.0/8']
            ),
            Route53Provider._cidr_location_name(
                ['10.0.0.0/8', '172.16.0.0/12']
            ),
        )

    def test_get_cidr_collection(self):
        provider, stubber = self._get_stubbed_provider()

        collection_summary = {
            'Id': 'col-1234',
            'Name': 'octodns',
            'Arn': 'arn:aws:route53:::cidrcollection/col-1234',
            'Version': 1,
        }

        # Collection exists
        stubber.add_response(
            'list_cidr_collections', {'CidrCollections': [collection_summary]}
        )
        result = provider._get_cidr_collection()
        self.assertEqual('col-1234', result)

        # Collection doesn't exist
        stubber.add_response(
            'list_cidr_collections',
            {
                'CidrCollections': [
                    {
                        'Id': 'col-other',
                        'Name': 'other',
                        'Arn': 'arn:aws:route53:::cidrcollection/col-other',
                        'Version': 1,
                    }
                ]
            },
        )
        result = provider._get_cidr_collection()
        self.assertIsNone(result)

        # Paginated response
        stubber.add_response(
            'list_cidr_collections',
            {
                'CidrCollections': [
                    {
                        'Id': 'col-other',
                        'Name': 'other',
                        'Arn': 'arn:aws:route53:::cidrcollection/col-other',
                        'Version': 1,
                    }
                ],
                'NextToken': 'token1',
            },
        )
        stubber.add_response(
            'list_cidr_collections',
            {
                'CidrCollections': [
                    {
                        'Id': 'col-found',
                        'Name': 'octodns',
                        'Arn': 'arn:aws:route53:::cidrcollection/col-found',
                        'Version': 1,
                    }
                ]
            },
        )
        result = provider._get_cidr_collection()
        self.assertEqual('col-found', result)

        stubber.assert_no_pending_responses()

    def test_create_cidr_collection(self):
        provider, stubber = self._get_stubbed_provider()

        stubber.add_response(
            'create_cidr_collection',
            {
                'Collection': {
                    'Id': 'col-new',
                    'Name': 'octodns',
                    'Arn': 'arn:aws:route53:::cidrcollection/col-new',
                    'Version': 1,
                },
                'Location': 'https://route53.amazonaws.com/cidrcollection/col-new',
            },
        )
        result = provider._create_cidr_collection()
        self.assertEqual('col-new', result)
        stubber.assert_no_pending_responses()

    def test_load_cidr_blocks(self):
        provider, stubber = self._get_stubbed_provider()

        stubber.add_response(
            'list_cidr_blocks',
            {
                'CidrBlocks': [
                    {'CidrBlock': '10.0.0.0/8', 'LocationName': 'r0'},
                    {'CidrBlock': '172.16.0.0/12', 'LocationName': 'r0'},
                    {'CidrBlock': '192.168.0.0/16', 'LocationName': 'r1'},
                ]
            },
            {'CollectionId': 'col-1234'},
        )

        result = provider._load_cidr_blocks('col-1234')
        self.assertEqual(
            {'r0': ['10.0.0.0/8', '172.16.0.0/12'], 'r1': ['192.168.0.0/16']},
            result,
        )

        # Second call should use cache
        result2 = provider._load_cidr_blocks('col-1234')
        self.assertEqual(result, result2)
        stubber.assert_no_pending_responses()

    def test_sync_cidr_locations(self):
        provider, stubber = self._get_stubbed_provider()

        loc = '0d6919570ce514c0'

        # Pre-populate cache with existing state (stale location left alone)
        provider._cidr_collections = {
            'col-1234': {
                loc: ['10.0.0.0/8'],
                'da3508145559327a': ['192.168.0.0/16'],
            }
        }

        stubber.add_response(
            'change_cidr_collection',
            {'Id': 'change-id-1234'},
            {
                'Id': 'col-1234',
                'Changes': [
                    {
                        'LocationName': loc,
                        'Action': 'PUT',
                        'CidrList': ['172.16.0.0/12'],
                    }
                ],
            },
        )

        desired = {loc: ['10.0.0.0/8', '172.16.0.0/12']}
        provider._sync_cidr_locations('col-1234', desired)

        # Cache should be invalidated
        self.assertNotIn('col-1234', provider._cidr_collections)
        stubber.assert_no_pending_responses()

    def test_sync_cidr_locations_add_blocks(self):
        provider, stubber = self._get_stubbed_provider()

        loc = '7bc59b45c0e21e40'

        # Location has existing blocks, new ones need adding
        provider._cidr_collections = {
            'col-1234': {loc: ['40.71.0.0/16', '10.0.0.0/8']}
        }

        stubber.add_response(
            'change_cidr_collection',
            {'Id': 'change-id-1234'},
            {
                'Id': 'col-1234',
                'Changes': [
                    {
                        'LocationName': loc,
                        'Action': 'PUT',
                        'CidrList': ['97.120.173.0/24'],
                    }
                ],
            },
        )

        desired = {loc: ['40.71.0.0/16', '10.0.0.0/8', '97.120.173.0/24']}
        provider._sync_cidr_locations('col-1234', desired)

        self.assertNotIn('col-1234', provider._cidr_collections)
        stubber.assert_no_pending_responses()

    def test_sync_cidr_locations_existing_subset(self):
        provider, stubber = self._get_stubbed_provider()

        loc = '93997fe8a8121085'

        # Desired is a subset of existing, nothing to add
        provider._cidr_collections = {
            'col-1234': {loc: ['10.0.0.0/8', '172.16.0.0/12']}
        }

        desired = {loc: ['10.0.0.0/8']}
        provider._sync_cidr_locations('col-1234', desired)

        # No API call should be made, cache should remain
        self.assertIn('col-1234', provider._cidr_collections)
        stubber.assert_no_pending_responses()

    def test_sync_cidr_locations_no_changes(self):
        provider, stubber = self._get_stubbed_provider()

        loc = '93997fe8a8121085'

        # Pre-populate cache - already matches desired
        provider._cidr_collections = {'col-1234': {loc: ['10.0.0.0/8']}}

        desired = {loc: ['10.0.0.0/8']}
        provider._sync_cidr_locations('col-1234', desired)

        # No API call should be made, cache should remain
        self.assertIn('col-1234', provider._cidr_collections)
        stubber.assert_no_pending_responses()

    def test_get_or_create_cidr_collection_existing(self):
        provider, stubber = self._get_stubbed_provider()

        # Collection already exists
        stubber.add_response(
            'list_cidr_collections',
            {
                'CidrCollections': [
                    {
                        'Id': 'col-existing',
                        'Name': 'octodns',
                        'Arn': 'arn:aws:route53:::cidrcollection/col-existing',
                        'Version': 1,
                    }
                ]
            },
        )
        result = provider._get_or_create_cidr_collection()
        self.assertEqual('col-existing', result)
        stubber.assert_no_pending_responses()

    def test_get_or_create_cidr_collection_creates(self):
        provider, stubber = self._get_stubbed_provider()

        # Collection doesn't exist
        stubber.add_response('list_cidr_collections', {'CidrCollections': []})
        # So it creates one
        stubber.add_response(
            'create_cidr_collection',
            {
                'Collection': {
                    'Id': 'col-new',
                    'Name': 'octodns',
                    'Arn': 'arn:aws:route53:::cidrcollection/col-new',
                    'Version': 1,
                },
                'Location': 'https://route53.amazonaws.com/cidrcollection/col-new',
            },
        )
        result = provider._get_or_create_cidr_collection()
        self.assertEqual('col-new', result)
        stubber.assert_no_pending_responses()

    def test_load_cidr_blocks_paginated(self):
        provider, stubber = self._get_stubbed_provider()

        stubber.add_response(
            'list_cidr_blocks',
            {
                'CidrBlocks': [
                    {'CidrBlock': '10.0.0.0/8', 'LocationName': 'r0'}
                ],
                'NextToken': 'token1',
            },
            {'CollectionId': 'col-1234'},
        )
        stubber.add_response(
            'list_cidr_blocks',
            {
                'CidrBlocks': [
                    {'CidrBlock': '172.16.0.0/12', 'LocationName': 'r0'}
                ]
            },
            {'CollectionId': 'col-1234', 'NextToken': 'token1'},
        )

        result = provider._load_cidr_blocks('col-1234')
        self.assertEqual({'r0': ['10.0.0.0/8', '172.16.0.0/12']}, result)
        stubber.assert_no_pending_responses()

    def test_extra_changes_cidr_drift(self):
        provider, stubber = self._get_stubbed_provider()

        provider._health_checks = {}
        provider._cidr_collections = {}

        zone = Zone('unit.tests.', [])
        subnet_record_data = {
            'dynamic': {
                'pools': {
                    'internal': {
                        'values': [
                            {'weight': 1, 'value': '10.0.0.1', 'status': 'up'}
                        ]
                    },
                    'external': {
                        'values': [
                            {'weight': 1, 'value': '2.2.2.2', 'status': 'up'}
                        ]
                    },
                },
                'rules': [
                    {
                        'pool': 'internal',
                        'subnets': ['10.0.0.0/8', '172.16.0.0/12'],
                    },
                    {'pool': 'external'},
                ],
            },
            'ttl': 60,
            'type': 'A',
            'values': ['1.1.2.1', '1.1.2.2'],
        }
        record = Record.new(zone, '', subnet_record_data)

        # RRsets that include a CidrRoutingConfig pointing to this record
        # plus a default catchall with LocationName '*'
        rrsets = [
            {
                'AliasTarget': {
                    'DNSName': '_octodns-internal-pool.unit.tests.',
                    'EvaluateTargetHealth': True,
                    'HostedZoneId': 'Z2',
                },
                'CidrRoutingConfig': {
                    'CollectionId': 'col-1234',
                    'LocationName': '93997fe8a8121085',
                },
                'Name': 'unit.tests.',
                'SetIdentifier': '0-internal-subnet',
                'Type': 'A',
            },
            {
                'AliasTarget': {
                    'DNSName': '_octodns-external-pool.unit.tests.',
                    'EvaluateTargetHealth': True,
                    'HostedZoneId': 'Z2',
                },
                'CidrRoutingConfig': {
                    'CollectionId': 'col-1234',
                    'LocationName': '*',
                },
                'Name': 'unit.tests.',
                'SetIdentifier': '1-external-subnet',
                'Type': 'A',
            },
        ]

        provider._r53_rrsets = {'z44': rrsets}

        # Desired subnets hash differently from existing LocationName (drift)
        result = provider._extra_changes_dynamic_needs_update('z44', record)
        self.assertTrue(result)

    def test_extra_changes_cidr_drift_wildcard(self):
        # Route53 returns the `*` in wildcard names octal escaped as `\052`,
        # drift on those records must still be found
        provider, stubber = self._get_stubbed_provider()

        provider._health_checks = {}
        provider._cidr_collections = {}

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            '*',
            {
                'dynamic': {
                    'pools': {
                        'internal': {
                            'values': [
                                {
                                    'weight': 1,
                                    'value': '10.0.0.1',
                                    'status': 'up',
                                }
                            ]
                        },
                        'external': {
                            'values': [
                                {
                                    'weight': 1,
                                    'value': '2.2.2.2',
                                    'status': 'up',
                                }
                            ]
                        },
                    },
                    'rules': [
                        {'pool': 'internal', 'subnets': ['10.0.0.0/8']},
                        {'pool': 'external'},
                    ],
                },
                'ttl': 60,
                'type': 'A',
                'values': ['1.1.2.1', '1.1.2.2'],
            },
        )

        provider._r53_rrsets = {
            'z44': [
                {
                    'AliasTarget': {
                        'DNSName': '_octodns-internal-pool.\\052.unit.tests.',
                        'EvaluateTargetHealth': True,
                        'HostedZoneId': 'Z2',
                    },
                    'CidrRoutingConfig': {
                        'CollectionId': 'col-1234',
                        # doesn't match the desired subnets, i.e. drift
                        'LocationName': 'deadbeefdeadbeef',
                    },
                    'Name': '\\052.unit.tests.',
                    'SetIdentifier': '0-internal-subnet',
                    'Type': 'A',
                }
            ]
        }

        self.assertTrue(
            provider._extra_changes_dynamic_needs_update('z44', record)
        )

    def test_extra_changes_health_check_wildcard(self):
        # Route53 returns the `*` in wildcard names octal escaped as `\052`,
        # their value rrsets must still be checked for health check changes
        provider, stubber = self._get_stubbed_provider()

        # the rrset's health check doesn't exist so it needs an update
        provider._health_checks = {}

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            '*',
            {
                'dynamic': {
                    'pools': {
                        'primary': {
                            'values': [{'value': '1.1.1.1', 'status': 'obey'}]
                        }
                    },
                    'rules': [{'pool': 'primary'}],
                },
                'ttl': 60,
                'type': 'A',
                'values': ['1.1.1.1'],
            },
        )

        provider._r53_rrsets = {
            'z44': [
                {
                    'HealthCheckId': 'gone',
                    'Name': '_octodns-primary-value.\\052.unit.tests.',
                    'ResourceRecords': [{'Value': '1.1.1.1'}],
                    'SetIdentifier': 'primary-000',
                    'TTL': 60,
                    'Type': 'A',
                    'Weight': 1,
                }
            ]
        }

        self.assertTrue(
            provider._extra_changes_dynamic_needs_update('z44', record)
        )

    def test_extra_changes_cidr_no_drift(self):
        provider, stubber = self._get_stubbed_provider()

        provider._health_checks = {}
        provider._cidr_collections = {}

        zone = Zone('unit.tests.', [])
        subnet_record_data = {
            'dynamic': {
                'pools': {
                    'internal': {
                        'values': [
                            {'weight': 1, 'value': '10.0.0.1', 'status': 'up'}
                        ]
                    },
                    'external': {
                        'values': [
                            {'weight': 1, 'value': '2.2.2.2', 'status': 'up'}
                        ]
                    },
                },
                'rules': [
                    {
                        'pool': 'internal',
                        'subnets': ['10.0.0.0/8', '172.16.0.0/12'],
                    },
                    {'pool': 'external'},
                ],
            },
            'ttl': 60,
            'type': 'A',
            'values': ['1.1.2.1', '1.1.2.2'],
        }
        record = Record.new(zone, '', subnet_record_data)

        rrsets = [
            {
                'AliasTarget': {
                    'DNSName': '_octodns-internal-pool.unit.tests.',
                    'EvaluateTargetHealth': True,
                    'HostedZoneId': 'Z2',
                },
                'CidrRoutingConfig': {
                    'CollectionId': 'col-1234',
                    'LocationName': '0d6919570ce514c0',
                },
                'Name': 'unit.tests.',
                'SetIdentifier': '0-internal-subnet',
                'Type': 'A',
            }
        ]

        # Add default catchall with LocationName '*'
        rrsets.append(
            {
                'AliasTarget': {
                    'DNSName': '_octodns-external-pool.unit.tests.',
                    'EvaluateTargetHealth': True,
                    'HostedZoneId': 'Z2',
                },
                'CidrRoutingConfig': {
                    'CollectionId': 'col-1234',
                    'LocationName': '*',
                },
                'Name': 'unit.tests.',
                'SetIdentifier': '1-external-subnet',
                'Type': 'A',
            }
        )

        provider._r53_rrsets = {'z44': rrsets}

        # No drift - same subnets, default catchall is skipped
        result = provider._extra_changes_dynamic_needs_update('z44', record)
        self.assertFalse(result)

    def test_extra_changes_cidr_wrong_record(self):
        provider, stubber = self._get_stubbed_provider()

        provider._health_checks = {}
        provider._cidr_collections = {}

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            'other',
            {
                'dynamic': {
                    'pools': {
                        'p': {
                            'values': [
                                {
                                    'weight': 1,
                                    'value': '1.1.1.1',
                                    'status': 'up',
                                }
                            ]
                        }
                    },
                    'rules': [{'pool': 'p'}],
                },
                'ttl': 60,
                'type': 'A',
                'values': ['1.1.1.1'],
            },
        )

        # CIDR rrset for a different record (unit.tests. not other.unit.tests.)
        rrsets = [
            {
                'AliasTarget': {
                    'DNSName': '_octodns-internal-pool.unit.tests.',
                    'EvaluateTargetHealth': True,
                    'HostedZoneId': 'Z2',
                },
                'CidrRoutingConfig': {
                    'CollectionId': 'col-1234',
                    'LocationName': '93997fe8a8121085',
                },
                'Name': 'unit.tests.',
                'SetIdentifier': '0-internal-subnet',
                'Type': 'A',
            }
        ]

        provider._r53_rrsets = {'z44': rrsets}

        result = provider._extra_changes_dynamic_needs_update('z44', record)
        self.assertFalse(result)

    def test_extra_changes_cidr_rule_index_out_of_range(self):
        provider, stubber = self._get_stubbed_provider()

        provider._health_checks = {}
        provider._cidr_collections = {}

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            '',
            {
                'dynamic': {
                    'pools': {
                        'p': {
                            'values': [
                                {
                                    'weight': 1,
                                    'value': '1.1.1.1',
                                    'status': 'up',
                                }
                            ]
                        }
                    },
                    'rules': [{'pool': 'p'}],
                },
                'ttl': 60,
                'type': 'A',
                'values': ['1.1.1.1'],
            },
        )

        # Rule index 5 is beyond the record's rules list
        rrsets = [
            {
                'AliasTarget': {
                    'DNSName': '_octodns-p-pool.unit.tests.',
                    'EvaluateTargetHealth': True,
                    'HostedZoneId': 'Z2',
                },
                'CidrRoutingConfig': {
                    'CollectionId': 'col-1234',
                    'LocationName': '93997fe8a8121085',
                },
                'Name': 'unit.tests.',
                'SetIdentifier': '5-p-subnet',
                'Type': 'A',
            }
        ]

        provider._r53_rrsets = {'z44': rrsets}

        result = provider._extra_changes_dynamic_needs_update('z44', record)
        self.assertFalse(result)

    def test_extra_changes_cidr_wrong_type(self):
        provider, stubber = self._get_stubbed_provider()

        provider._health_checks = {}
        provider._cidr_collections = {}

        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone,
            '',
            {
                'dynamic': {
                    'pools': {
                        'p': {
                            'values': [
                                {'weight': 1, 'value': '::1', 'status': 'up'}
                            ]
                        }
                    },
                    'rules': [{'pool': 'p'}],
                },
                'ttl': 60,
                'type': 'AAAA',
                'values': ['::1'],
            },
        )

        # CIDR rrset with wrong type (A vs AAAA)
        rrsets = [
            {
                'AliasTarget': {
                    'DNSName': '_octodns-internal-pool.unit.tests.',
                    'EvaluateTargetHealth': True,
                    'HostedZoneId': 'Z2',
                },
                'CidrRoutingConfig': {
                    'CollectionId': 'col-1234',
                    'LocationName': '93997fe8a8121085',
                },
                'Name': 'unit.tests.',
                'SetIdentifier': '0-internal-subnet',
                'Type': 'A',
            }
        ]

        provider._r53_rrsets = {'z44': rrsets}

        result = provider._extra_changes_dynamic_needs_update('z44', record)
        self.assertFalse(result)

    def test_apply_with_subnet_records(self):
        provider, stubber = self._get_stubbed_provider()

        provider._health_checks = {}
        provider.get_health_check_id = lambda r, v, s, c: None
        provider._r53_zones = {'unit.tests.': '/hostedzone/z42'}

        zone = Zone('unit.tests.', [])
        subnet_record_data = {
            'dynamic': {
                'pools': {
                    'internal': {
                        'values': [
                            {'weight': 1, 'value': '10.0.0.1', 'status': 'up'}
                        ]
                    },
                    'external': {
                        'values': [
                            {'weight': 1, 'value': '2.2.2.2', 'status': 'up'}
                        ]
                    },
                },
                'rules': [
                    {'pool': 'internal', 'subnets': ['10.0.0.0/8']},
                    {'pool': 'external'},
                ],
            },
            'ttl': 60,
            'type': 'A',
            'values': ['1.1.2.1'],
        }
        record = Record.new(zone, '', subnet_record_data)
        zone.add_record(record)

        plan = Mock()
        plan.desired = zone
        plan.changes = [Create(record)]
        plan.dnssec_meta = None

        # Stub: list_cidr_collections (find existing)
        stubber.add_response(
            'list_cidr_collections',
            {
                'CidrCollections': [
                    {
                        'Id': 'col-1234',
                        'Name': 'octodns',
                        'Arn': 'arn:aws:route53:::cidrcollection/col-1234',
                        'Version': 1,
                    }
                ]
            },
        )
        # Stub: list_cidr_blocks (to compute diff)
        stubber.add_response(
            'list_cidr_blocks', {'CidrBlocks': []}, {'CollectionId': 'col-1234'}
        )
        # Stub: change_cidr_collection (to sync)
        stubber.add_response(
            'change_cidr_collection',
            {'Id': 'change-1'},
            {
                'Id': 'col-1234',
                'Changes': [
                    {
                        'LocationName': '93997fe8a8121085',
                        'Action': 'PUT',
                        'CidrList': ['10.0.0.0/8'],
                    }
                ],
            },
        )
        # Stub: load_records (existing rrsets)
        stubber.add_response(
            'list_resource_record_sets',
            {'ResourceRecordSets': [], 'IsTruncated': False, 'MaxItems': '100'},
            {'HostedZoneId': '/hostedzone/z42'},
        )
        # Stub: change_resource_record_sets (apply)
        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'change-1',
                    'Status': 'PENDING',
                    'SubmittedAt': '2024-01-01T00:00:00Z',
                }
            },
        )

        provider._apply(plan)
        stubber.assert_no_pending_responses()

    def test_apply_delete_subnet_records(self):
        provider, stubber = self._get_stubbed_provider()

        provider._health_checks = {}
        provider.get_health_check_id = lambda r, v, s, c: None
        provider._r53_zones = {'unit.tests.': '/hostedzone/z42'}

        zone = Zone('unit.tests.', [])
        subnet_record_data = {
            'dynamic': {
                'pools': {
                    'internal': {
                        'values': [
                            {'weight': 1, 'value': '10.0.0.1', 'status': 'up'}
                        ]
                    },
                    'external': {
                        'values': [
                            {'weight': 1, 'value': '2.2.2.2', 'status': 'up'}
                        ]
                    },
                },
                'rules': [
                    {'pool': 'internal', 'subnets': ['10.0.0.0/8']},
                    {'pool': 'external'},
                ],
            },
            'ttl': 60,
            'type': 'A',
            'values': ['1.1.2.1'],
        }
        existing = Record.new(zone, '', subnet_record_data)

        # Also include a dynamic geo record being deleted to exercise
        # the branch where existing dynamic rules have no subnets
        geo_record_data = {
            'dynamic': {
                'pools': {
                    'one': {'values': [{'value': '3.3.3.3'}]},
                    'two': {'values': [{'value': '4.4.4.4'}]},
                },
                'rules': [{'geos': ['EU'], 'pool': 'two'}, {'pool': 'one'}],
            },
            'ttl': 60,
            'type': 'A',
            'values': ['3.3.3.3'],
        }
        geo_existing = Record.new(zone, 'geo', geo_record_data)

        plan = Mock()
        # Desired zone has no subnet records
        plan.desired = Zone('unit.tests.', [])
        plan.changes = [Delete(geo_existing), Delete(existing)]
        plan.dnssec_meta = None

        # Stub: list_cidr_collections (lookup existing collection)
        stubber.add_response(
            'list_cidr_collections',
            {
                'CidrCollections': [
                    {
                        'Id': 'col-1234',
                        'Name': 'octodns',
                        'Arn': 'arn:aws:route53:::cidrcollection/col-1234',
                        'Version': 1,
                    }
                ]
            },
        )
        # Stub: load_records (existing rrsets)
        stubber.add_response(
            'list_resource_record_sets',
            {'ResourceRecordSets': [], 'IsTruncated': False, 'MaxItems': '100'},
            {'HostedZoneId': '/hostedzone/z42'},
        )
        # Stub: change_resource_record_sets (apply)
        stubber.add_response(
            'change_resource_record_sets',
            {
                'ChangeInfo': {
                    'Id': 'change-1',
                    'Status': 'PENDING',
                    'SubmittedAt': '2024-01-01T00:00:00Z',
                }
            },
        )

        provider._apply(plan)
        stubber.assert_no_pending_responses()

    def test_mod_Update_set_math(self):
        provider = Route53Provider('test', 'abc', '123')

        def stub(*args, **kwargs):
            pass

        provider._gc_health_checks = stub

        a = Record.new(
            self.expected,
            '',
            {'ttl': 61, 'type': 'A', 'values': ['2.2.3.4', '3.2.3.4']},
        )
        b = Record.new(
            self.expected,
            '',
            {'ttl': 62, 'type': 'TXT', 'values': ['Hello World!']},
        )

        # same record so won't hit new or delete cases
        change = Update(a, a)
        ret = provider._mod_Update(change, 'z42', None)
        self.assertEqual(1, len(ret))
        self.assertEqual('UPSERT', ret[0]['Action'])

        # will hit the new and delete cases since they records won't be set
        # equivilent, we're kinda abusing things here since they're completely
        # different record types
        change = Update(a, b)
        ret = provider._mod_Update(change, 'z42', None)
        self.assertEqual(2, len(ret))
        # delete before create
        self.assertEqual('DELETE', ret[0]['Action'])
        self.assertEqual('CREATE', ret[1]['Action'])


class TestRoute53ProviderDnssec(TestCase):
    # a DNSKEY and DS pair for unit.tests., computed independently from
    # RFC 4034, the digest is upper case, as Route53 may return it
    KSK_KEY = 'QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+fw=='
    KSK_DIGEST = (
        'C229401671848CAD33AC10B66B09740873EED819A6F9B5DD165395F0F66342CC'
    )
    DNSKEY = f'257 3 13 {KSK_KEY}'
    DS = f'61465 13 2 {KSK_DIGEST}'
    ARN = 'arn:aws:kms:us-east-1:123456789012:key/abcd'

    def _provider(self, **kwargs):
        provider = Route53Provider('test', 'abc', '123', **kwargs)
        stubber = Stubber(provider._conn)
        stubber.activate()
        if not octodns_supports_dnssec:
            # TODO(dnssec): remove this once octodns core with DNSSEC support is released
            provider._dnssec_log_ds = Mock()
        return provider, stubber

    def _zone(self, enabled=None):
        zone = Zone('unit.tests.', [])
        if enabled is not None:
            zone.dnssec = {'enabled': enabled}
        return zone

    def _ksk(self, name='octodns', status='ACTIVE', **kwargs):
        ksk = {'Name': name, 'Status': status}
        ksk.update(kwargs)
        return ksk

    def _get_dnssec(self, stubber, serve='SIGNING', ksks=(), message=None):
        status = {'ServeSignature': serve}
        if message is not None:
            status['StatusMessage'] = message
        stubber.add_response(
            'get_dnssec',
            {'Status': status, 'KeySigningKeys': list(ksks)},
            {'HostedZoneId': 'z42'},
        )

    def _change_info(self):
        return {
            'Id': 'a12',
            'Status': 'PENDING',
            'SubmittedAt': '2017-01-29T01:02:03Z',
        }

    def _plan(self, zone, operations=None, changes=()):
        kwargs = {}
        if operations is not None:
            kwargs['meta'] = {'dnssec': {'operations': operations}}
            # Plan.dnssec_meta only reports operations for a desired zone
            # that configures dnssec.enabled
            if not getattr(zone, 'dnssec', None):
                zone.dnssec = {'enabled': 'stop_signing' not in operations}
        plan = Plan(zone, zone, list(changes), True, **kwargs)
        if not hasattr(Plan, 'dnssec_meta'):
            # TODO(dnssec): remove this once octodns core with DNSSEC support is released
            plan.dnssec_meta = kwargs['meta'] if operations else None
        return plan

    def _apply(self, provider, plan):
        with patch.object(provider, '_get_zone_id', return_value='z42'):
            with patch.object(provider, '_load_records', return_value={}):
                provider._apply(plan)

    def test_class_flags(self):
        self.assertTrue(Route53Provider.SUPPORTS_DNSSEC)
        self.assertFalse(
            getattr(Route53Provider, 'SUPPORTS_DNSSEC_DS_WITHDRAWAL', False)
        )

    def test_config(self):
        provider, _ = self._provider()
        self.assertIsNone(provider.dnssec_kms_key_arn)
        self.assertEqual('octodns', provider.dnssec_ksk_name)
        self.assertTrue(provider.SUPPORTS_DNSSEC)

        provider, _ = self._provider(
            dnssec_kms_key_arn=self.ARN, dnssec_ksk_name='my_ksk_1'
        )
        self.assertEqual(self.ARN, provider.dnssec_kms_key_arn)
        self.assertEqual('my_ksk_1', provider.dnssec_ksk_name)

        for name in ('ab', 'a' * 129, 'has-dash', 'has space', '', None, 12):
            with self.assertRaises(Route53ProviderException) as ctx:
                self._provider(dnssec_ksk_name=name)
            self.assertEqual(
                'dnssec_ksk_name must be 3-128 letters, digits and '
                'underscores',
                str(ctx.exception),
            )
        # the bounds are fine
        self._provider(dnssec_ksk_name='abc')
        self._provider(dnssec_ksk_name='a' * 128)

    def test_private_does_not_support_dnssec(self):
        provider, _ = self._provider(private=True)
        self.assertFalse(provider.SUPPORTS_DNSSEC)
        provider, _ = self._provider(vpc_id='vpc-1', vpc_region='us-east-1')
        self.assertFalse(provider.SUPPORTS_DNSSEC)
        provider, _ = self._provider(private=False)
        self.assertTrue(provider.SUPPORTS_DNSSEC)
        self.assertTrue(Route53Provider.SUPPORTS_DNSSEC)

    def test_dnssec_state_missing_zone(self):
        provider, stubber = self._provider()
        with patch.object(provider, '_get_zone_id', return_value=None):
            self.assertEqual(
                {'signing': False}, provider._dnssec_state(self._zone())
            )
        stubber.assert_no_pending_responses()

    def test_dnssec_state(self):
        provider, stubber = self._provider()
        zone = self._zone()
        for serve, expected in (
            ('SIGNING', (True, False)),
            ('NOT_SIGNING', (False, False)),
            ('DELETING', (True, True)),
            ('ACTION_NEEDED', (True, False)),
            ('INTERNAL_FAILURE', (None, False)),
        ):
            self._get_dnssec(stubber, serve)
            with patch.object(provider, '_get_zone_id', return_value='z42'):
                state = provider._dnssec_state(zone)
            self.assertEqual(
                {
                    'signing': expected[0],
                    'in_progress': expected[1],
                    'provider_state': serve,
                },
                state,
            )

        # status message is appended
        self._get_dnssec(stubber, 'ACTION_NEEDED', message='fix the key')
        with patch.object(provider, '_get_zone_id', return_value='z42'):
            state = provider._dnssec_state(zone)
        self.assertEqual('ACTION_NEEDED: fix the key', state['provider_state'])

        # an empty one isn't
        self._get_dnssec(stubber, 'SIGNING', message='')
        with patch.object(provider, '_get_zone_id', return_value='z42'):
            state = provider._dnssec_state(zone)
        self.assertEqual('SIGNING', state['provider_state'])

        # unknown statuses are in progress, with a warning
        self._get_dnssec(stubber, 'SOMETHING_NEW')
        with patch.object(provider, '_get_zone_id', return_value='z42'):
            with self.assertLogs('Route53Provider[test]', 'WARNING') as logs:
                state = provider._dnssec_state(zone)
        self.assertEqual(
            {
                'signing': None,
                'in_progress': True,
                'provider_state': 'SOMETHING_NEW',
            },
            state,
        )
        self.assertTrue(any('SOMETHING_NEW' in m for m in logs.output))
        stubber.assert_no_pending_responses()

    def test_dnssec_keys_missing_zone(self):
        provider, stubber = self._provider()
        with patch.object(provider, '_get_zone_id', return_value=None):
            self.assertEqual([], provider._dnssec_keys(self._zone()))

    def test_dnssec_keys(self):
        provider, stubber = self._provider()
        zone = self._zone()

        def keys(serve, status):
            self._get_dnssec(
                stubber,
                serve,
                [
                    self._ksk(
                        status=status,
                        DNSKEYRecord=self.DNSKEY,
                        DSRecord=self.DS,
                        KmsArn=self.ARN,
                    )
                ],
            )
            with patch.object(provider, '_get_zone_id', return_value='z42'):
                return provider._dnssec_keys(zone)

        entry = {'dnskey': self.DNSKEY, 'role': 'ksk', 'ds': [self.DS]}
        for serve, status, state in (
            ('DELETING', 'ACTIVE', 'retired'),
            ('DELETING', 'INACTIVE', 'retired'),
            ('DELETING', 'ACTION_NEEDED', 'retired'),
            ('SIGNING', 'ACTIVE', 'active'),
            ('SIGNING', 'INACTIVE', 'retired'),
            ('SIGNING', 'DELETING', 'retired'),
            ('SIGNING', 'SOMETHING_NEW', 'retired'),
            ('SIGNING', 'ACTION_NEEDED', None),
            ('SIGNING', 'INTERNAL_FAILURE', None),
            ('ACTION_NEEDED', 'ACTIVE', 'active'),
            ('ACTION_NEEDED', 'INACTIVE', 'retired'),
            ('ACTION_NEEDED', 'DELETING', 'retired'),
            ('ACTION_NEEDED', 'ACTION_NEEDED', None),
            ('ACTION_NEEDED', 'INTERNAL_FAILURE', None),
        ):
            expected = dict(entry)
            if state is not None:
                expected['state'] = state
            self.assertEqual([expected], keys(serve, status), (serve, status))

        # no keys when nothing is signing, or we can't tell what's served
        for serve in ('NOT_SIGNING', 'INTERNAL_FAILURE', 'SOMETHING_NEW'):
            for status in ('ACTIVE', 'INACTIVE', 'DELETING'):
                self.assertEqual([], keys(serve, status), (serve, status))

        # no KmsArn or anything else leaks, and KSKs without a DNSKEY are
        # skipped, one without a DS has none
        self._get_dnssec(
            stubber,
            'SIGNING',
            [
                self._ksk('first'),
                self._ksk('second', DNSKEYRecord=self.DNSKEY, KmsArn=self.ARN),
            ],
        )
        with patch.object(provider, '_get_zone_id', return_value='z42'):
            self.assertEqual(
                [{'dnskey': self.DNSKEY, 'role': 'ksk', 'state': 'active'}],
                provider._dnssec_keys(zone),
            )
        stubber.assert_no_pending_responses()

    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_dnssec_keys_core(self):
        # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
        provider, stubber = self._provider()
        self._get_dnssec(
            stubber,
            'SIGNING',
            [
                self._ksk(
                    DNSKEYRecord=self.DNSKEY, DSRecord=self.DS, KmsArn=self.ARN
                )
            ],
        )
        with patch.object(provider, '_get_zone_id', return_value='z42'):
            keys = provider.dnssec_keys(self._zone())
        self.assertEqual(1, len(keys))
        self.assertEqual('ksk', keys[0]['role'])
        self.assertEqual('active', keys[0]['state'])
        self.assertEqual(61465, keys[0]['key_tag'])
        self.assertEqual(13, keys[0]['algorithm'])
        self.assertEqual(
            [f'61465 13 2 {self.KSK_DIGEST.lower()}'],
            [ds.to_rdata_text() for ds in keys[0]['ds']],
        )

    # TODO(dnssec): remove the create=True patch below once octodns core
    # with DNSSEC support is released, the real super() can be used then
    def _operations(self, provider, zone, ops, ksks=None, serve='NOT_SIGNING'):
        # when ksks is None there's no state lookup, as for a missing zone
        with patch.object(
            BaseProvider, '_dnssec_operations', create=True, return_value=ops
        ):
            with patch.object(provider, '_get_zone_id', return_value='z42'):
                if ksks is not None:
                    self._get_dnssec(provider._stubber, serve, ksks)
                    provider._dnssec_state(zone)
                return provider._dnssec_operations(zone, {}, True)

    def test_dnssec_operations(self):
        provider, stubber = self._provider()
        provider._stubber = stubber
        zone = self._zone()

        # an active key of any name, or the named one in anything but
        # DELETING, is enough
        for ksks in (
            [self._ksk('other')],
            [self._ksk('other', 'INACTIVE'), self._ksk('octodns', 'INACTIVE')],
            [self._ksk(status='ACTION_NEEDED')],
            [self._ksk(status='INTERNAL_FAILURE')],
            [self._ksk(status='DELETING'), self._ksk('other')],
        ):
            self.assertEqual(
                ['enable'], self._operations(provider, zone, ['enable'], ksks)
            )

        # the named key is being deleted
        with self.assertRaises(Route53ProviderException) as ctx:
            self._operations(
                provider, zone, ['enable'], [self._ksk(status='DELETING')]
            )
        self.assertIn('octodns', str(ctx.exception))
        self.assertIn('DELETING', str(ctx.exception))

        # none usable, and nothing to create one with
        for ksks in ([], [self._ksk('other', 'ACTION_NEEDED')]):
            with self.assertRaises(Route53ProviderException) as ctx:
                self._operations(provider, zone, ['enable'], ksks)
            self.assertIn('dnssec_kms_key_arn', str(ctx.exception))

        # no state lookup, a missing zone has no keys
        with self.assertRaises(Route53ProviderException):
            self._operations(provider, zone, ['enable'])

        # nothing is checked when no enable is planned
        for ops in ([], ['stop_signing']):
            self.assertEqual(ops, self._operations(provider, zone, ops, []))
        stubber.assert_no_pending_responses()
        self.assertEqual({}, provider._dnssec_last_state)

        # a KMS key means one can be created
        provider, stubber = self._provider(dnssec_kms_key_arn=self.ARN)
        provider._stubber = stubber
        self.assertEqual(
            ['enable'], self._operations(provider, zone, ['enable'], [])
        )
        self.assertEqual({}, provider._dnssec_last_state)

    def test_dnssec_last_state(self):
        provider, stubber = self._provider()
        zone = self._zone()

        def names():
            return [
                k['Name']
                for k in provider._dnssec_last_state[zone.name][
                    'KeySigningKeys'
                ]
            ]

        with patch.object(provider, '_get_zone_id', return_value='z42'):
            self._get_dnssec(stubber, 'SIGNING', [self._ksk('one')])
            provider._dnssec_state(zone)
            self.assertEqual(['one'], names())
            # overwritten by the next one
            self._get_dnssec(stubber, 'SIGNING', [self._ksk('two')])
            provider._dnssec_state(zone)
            self.assertEqual(['two'], names())
        # and cleared when there's no lookup
        with patch.object(provider, '_get_zone_id', return_value=None):
            provider._dnssec_state(zone)
        self.assertEqual({}, provider._dnssec_last_state)
        stubber.assert_no_pending_responses()

    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_plan_signed_zone_needs_no_ksk(self):
        # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
        provider, stubber = self._provider()
        with (
            patch.object(provider, '_get_zone_id', return_value='z42'),
            patch.object(provider, '_load_records', return_value={}),
        ):
            # signed, with only another KSK that needs attention, nothing to
            # enable and one lookup only
            self._get_dnssec(
                stubber, 'ACTION_NEEDED', [self._ksk('other', 'ACTION_NEEDED')]
            )
            self.assertIsNone(provider.plan(self._zone(enabled=True)))
            stubber.assert_no_pending_responses()

    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_plan_enable_needs_ksk(self):
        # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
        provider, stubber = self._provider()
        with (
            patch.object(provider, '_get_zone_id', return_value='z42'),
            patch.object(provider, '_load_records', return_value={}),
        ):
            self._get_dnssec(stubber, 'NOT_SIGNING')
            with self.assertRaises(Route53ProviderException) as ctx:
                provider.plan(self._zone(enabled=True))
            self.assertIn('dnssec_kms_key_arn', str(ctx.exception))
            stubber.assert_no_pending_responses()

            # a usable one is fine, still one lookup per plan
            self._get_dnssec(stubber, 'NOT_SIGNING', [self._ksk('other')])
            plan = provider.plan(self._zone(enabled=True))
            self.assertEqual(['enable'], plan.meta['dnssec']['operations'])
            stubber.assert_no_pending_responses()

    def _private_provider(self, **kwargs):
        provider, stubber = self._provider(**kwargs)
        provider._r53_zones = {'unit.tests.': 'z42', 'public.tests.': 'z43'}
        provider._private_zone_names = {'unit.tests.'}
        return provider, stubber

    def test_private_zone_names_recorded(self):
        zones = {
            'HostedZones': [
                {
                    'Id': 'z40',
                    'Name': 'unit.tests.',
                    'CallerReference': 'abc',
                    'Config': {'PrivateZone': True},
                },
                {
                    'Id': 'z41',
                    'Name': 'public.tests.',
                    'CallerReference': 'abc',
                    'Config': {'PrivateZone': False},
                },
                {'Id': 'z42', 'Name': 'bare.tests.', 'CallerReference': 'abc'},
            ],
            'Marker': 'm',
            'IsTruncated': False,
            'MaxItems': '100',
        }
        provider, stubber = self._provider()
        stubber.add_response('list_hosted_zones', zones)
        provider.update_r53_zones('unit.tests.')
        self.assertEqual({'unit.tests.'}, provider._private_zone_names)

        # by name
        provider, stubber = self._provider(get_zones_by_name=True)
        stubber.add_response(
            'list_hosted_zones_by_name',
            {
                'HostedZones': zones['HostedZones'][:1],
                'DNSName': 'unit.tests.',
                'IsTruncated': False,
                'MaxItems': '100',
            },
            {'DNSName': 'unit.tests.', 'MaxItems': '100'},
        )
        self.assertEqual('z40', provider._get_zone_id('unit.tests.'))
        self.assertEqual({'unit.tests.'}, provider._private_zone_names)

        stubber.add_response(
            'list_hosted_zones_by_name',
            {
                'HostedZones': zones['HostedZones'][1:2],
                'DNSName': 'public.tests.',
                'IsTruncated': False,
                'MaxItems': '100',
            },
            {'DNSName': 'public.tests.', 'MaxItems': '100'},
        )
        self.assertEqual('z41', provider._get_zone_id('public.tests.'))
        self.assertEqual({'unit.tests.'}, provider._private_zone_names)

        # a VPC's zones are all private
        provider, stubber = self._provider(
            vpc_id='vpc-1', vpc_region='us-east-1'
        )
        stubber.add_response(
            'list_hosted_zones_by_vpc',
            {
                'HostedZoneSummaries': [
                    {
                        'HostedZoneId': 'z41',
                        'Name': 'vpc.tests.',
                        'Owner': {'OwningAccount': '123456789012'},
                    }
                ],
                'MaxItems': '100',
            },
            {'VPCId': 'vpc-1', 'VPCRegion': 'us-east-1'},
        )
        provider.update_r53_zones('vpc.tests.')
        self.assertEqual({'vpc.tests.'}, provider._private_zone_names)

    def test_private_zone_unsupported(self):
        provider, stubber = self._private_provider()
        zone = self._zone(enabled=True)
        with self.assertRaises(SupportsException) as ctx:
            provider._process_desired_zone(zone)
        self.assertIn(
            'DNSSEC not supported for private zone unit.tests.',
            str(ctx.exception),
        )

        provider, stubber = self._private_provider(strict_supports=False)
        with self.assertLogs('Route53Provider[test]', 'WARNING') as logs:
            provider._process_desired_zone(zone)
        self.assertTrue(any('ignoring dnssec config' in m for m in logs.output))
        self.assertEqual({}, zone.dnssec)

        # a public one is left alone, and so is a disabled one
        for name, enabled in (('public.tests.', True), ('unit.tests.', False)):
            other = Zone(name, [])
            other.dnssec = {'enabled': enabled}
            provider._process_desired_zone(other)
            self.assertEqual({'enabled': enabled}, other.dnssec)

        # no GetDNSSEC for a private zone
        self.assertEqual({'signing': False}, provider._dnssec_state(zone))
        self.assertEqual([], provider._dnssec_keys(zone))
        stubber.assert_no_pending_responses()

    def test_dnssec_state_warnings(self):
        provider, stubber = self._provider()
        zone = self._zone()
        self._get_dnssec(
            stubber,
            'ACTION_NEEDED',
            [
                self._ksk('bad', 'ACTION_NEEDED', StatusMessage='kms denied'),
                self._ksk('worse', 'INTERNAL_FAILURE'),
                self._ksk('fine'),
            ],
            message='check the key',
        )
        with patch.object(provider, '_get_zone_id', return_value='z42'):
            with self.assertLogs('Route53Provider[test]', 'WARNING') as logs:
                provider._dnssec_state(zone)
        out = '\n'.join(logs.output)
        self.assertIn('ACTION_NEEDED: check the key', out)
        self.assertIn('KMS key', out)
        self.assertIn('bad status is ACTION_NEEDED: kms denied', out)
        self.assertIn('worse status is INTERNAL_FAILURE', out)
        self.assertNotIn('fine', out)
        self.assertEqual(3, len(logs.output))

        # INTERNAL_FAILURE without a message
        self._get_dnssec(stubber, 'INTERNAL_FAILURE')
        with patch.object(provider, '_get_zone_id', return_value='z42'):
            with self.assertLogs('Route53Provider[test]', 'WARNING') as logs:
                provider._dnssec_state(zone)
        self.assertEqual(1, len(logs.output))
        self.assertIn('INTERNAL_FAILURE,', logs.output[0])

        # healthy is quiet
        self._get_dnssec(stubber, 'SIGNING', [self._ksk()])
        with patch.object(provider, '_get_zone_id', return_value='z42'):
            with self.assertNoLogs('Route53Provider[test]', 'WARNING'):
                provider._dnssec_state(zone)

    def test_dnssec_enable_deleting_named_ksk(self):
        provider, stubber = self._provider(dnssec_kms_key_arn=self.ARN)
        self._get_dnssec(stubber, 'NOT_SIGNING', [self._ksk(status='DELETING')])
        with self.assertRaises(Route53ProviderException) as ctx:
            self._apply(provider, self._plan(self._zone(), ['enable']))
        self.assertIn('DELETING', str(ctx.exception))
        stubber.assert_no_pending_responses()

    def test_dnssec_enable_activates_action_needed_ksk(self):
        provider, stubber = self._provider()
        provider._dnssec_log_ds = Mock()
        self._get_dnssec(
            stubber, 'NOT_SIGNING', [self._ksk(status='ACTION_NEEDED')]
        )
        stubber.add_response(
            'activate_key_signing_key',
            {'ChangeInfo': self._change_info()},
            {'HostedZoneId': 'z42', 'Name': 'octodns'},
        )
        stubber.add_response(
            'enable_hosted_zone_dnssec',
            {'ChangeInfo': self._change_info()},
            {'HostedZoneId': 'z42'},
        )
        self._apply(provider, self._plan(self._zone(), ['enable']))
        stubber.assert_no_pending_responses()

    def test_process_desired_zone_no_dnssec(self):
        # nothing is looked up unless dnssec is enabled
        provider, stubber = self._provider()
        with patch.object(provider, '_get_zone_id') as get_zone_id:
            provider._process_desired_zone(Zone('unit.tests.', []))
            provider._process_desired_zone(self._zone())
            provider._process_desired_zone(self._zone(enabled=False))
            zone = self._zone()
            zone.dnssec = {}
            provider._process_desired_zone(zone)
            get_zone_id.assert_not_called()

            # enabled, a public zone
            provider._process_desired_zone(self._zone(enabled=True))
            get_zone_id.assert_called_once_with('unit.tests.')

        # unsupported, e.g. private, is left to core
        provider, stubber = self._provider(private=True)
        with patch.object(provider, '_get_zone_id') as get_zone_id:
            # TODO(dnssec): remove the branch once octodns core with DNSSEC support is released
            if octodns_supports_dnssec:
                with self.assertRaises(SupportsException):
                    provider._process_desired_zone(self._zone(enabled=True))
            else:
                provider._process_desired_zone(self._zone(enabled=True))
            get_zone_id.assert_not_called()

    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_plan_meta(self):
        # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
        provider, stubber = self._provider(dnssec_kms_key_arn=self.ARN)
        with (
            patch.object(provider, '_get_zone_id', return_value='z42'),
            patch.object(provider, '_load_records', return_value={}),
        ):
            # not configured, nothing planned
            self.assertIsNone(provider._plan_meta(None, self._zone(), []))

            self._get_dnssec(stubber, 'NOT_SIGNING')
            meta = provider._plan_meta(None, self._zone(enabled=True), [])
            self.assertEqual(['enable'], meta['dnssec']['operations'])
            self.assertFalse(meta['dnssec']['state']['signing'])

            self._get_dnssec(stubber, 'SIGNING')
            self.assertIsNone(
                provider._plan_meta(None, self._zone(enabled=True), [])
            )

            self._get_dnssec(stubber, 'SIGNING')
            meta = provider._plan_meta(None, self._zone(enabled=False), [])
            self.assertEqual(['stop_signing'], meta['dnssec']['operations'])
        stubber.assert_no_pending_responses()

    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_plan_end_to_end(self):
        # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
        provider, stubber = self._provider(dnssec_kms_key_arn=self.ARN)
        zone = self._zone(enabled=True)
        with (
            patch.object(provider, '_get_zone_id', return_value='z42'),
            patch.object(provider, '_load_records', return_value={}),
        ):
            self._get_dnssec(stubber, 'NOT_SIGNING')
            plan = provider.plan(zone)
            self.assertEqual(['enable'], plan.meta['dnssec']['operations'])
            self.assertEqual([], plan.changes)

            zone = self._zone(enabled=False)
            self._get_dnssec(stubber, 'SIGNING')
            plan = provider.plan(zone)
            self.assertEqual(
                ['stop_signing'], plan.meta['dnssec']['operations']
            )
            # core plans DnssecOperation members, they dispatch like the
            # plain strings
            from octodns.provider.base import DnssecOperation

            self.assertIs(
                DnssecOperation.STOP_SIGNING,
                plan.meta['dnssec']['operations'][0],
            )
            stubber.add_response(
                'disable_hosted_zone_dnssec',
                {'ChangeInfo': self._change_info()},
                {'HostedZoneId': 'z42'},
            )
            provider._apply(plan)
        stubber.assert_no_pending_responses()

    def test_apply_no_meta(self):
        provider, stubber = self._provider()
        zone = self._zone()
        # a plan without meta and no changes sends nothing
        self._apply(provider, self._plan(zone))
        # nor a plan without dnssec_meta at all, as in released octoDNS
        plan = Mock()
        plan.desired = zone
        plan.changes = []
        del plan.dnssec_meta
        self._apply(provider, plan)
        stubber.assert_no_pending_responses()

    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_apply_ignores_meta_without_dnssec_config(self):
        # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
        provider, stubber = self._provider()
        zone = self._zone()
        # operations in meta are ignored when the desired zone doesn't
        # configure dnssec.enabled, Plan.dnssec_meta is None
        plan = Plan(
            zone,
            zone,
            [],
            True,
            meta={'dnssec': {'operations': ['stop_signing']}},
        )
        self.assertIsNone(plan.dnssec_meta)
        self._apply(provider, plan)
        # nor when there's meta without dnssec in it
        zone.dnssec = {'enabled': True}
        plan = Plan(zone, zone, [], True, meta={})
        self.assertIsNone(plan.dnssec_meta)
        self._apply(provider, plan)
        stubber.assert_no_pending_responses()

    def test_apply_meta_only_sends_no_batch(self):
        provider, stubber = self._provider()
        with patch.object(provider, '_really_apply') as really_apply:
            self._apply(provider, self._plan(self._zone(), []))
            really_apply.assert_not_called()

    def test_apply_records_then_dnssec(self):
        provider, stubber = self._provider()
        zone = self._zone()
        record = Record.new(
            zone, 'a', {'type': 'A', 'ttl': 30, 'value': '1.2.3.4'}
        )
        plan = self._plan(zone, ['stop_signing'], [Create(record)])
        order = Mock()
        with (
            patch.object(provider, '_really_apply', order.really_apply),
            patch.object(
                provider,
                '_mod_Create',
                return_value=[
                    {
                        'Action': 'UPSERT',
                        'ResourceRecordSet': {
                            'Name': 'a.unit.tests.',
                            'Type': 'A',
                        },
                    }
                ],
            ),
            patch.object(provider, '_dnssec_stop_signing', order.stop_signing),
        ):
            self._apply(provider, plan)
        self.assertEqual(
            ['really_apply', 'stop_signing'], [c[0] for c in order.mock_calls]
        )
        order.stop_signing.assert_called_once_with(zone, 'z42')

    def test_apply_unknown_operation(self):
        provider, stubber = self._provider()
        plan = self._plan(self._zone(), ['withdraw_ds'])
        with self.assertRaises(Route53ProviderException) as ctx:
            self._apply(provider, plan)
        self.assertEqual(
            'unit.tests.: unsupported DNSSEC operation withdraw_ds',
            str(ctx.exception),
        )

    def test_dnssec_enable_active_ksk(self):
        provider, stubber = self._provider()
        provider._dnssec_log_ds = Mock()
        zone = self._zone()
        self._get_dnssec(stubber, 'NOT_SIGNING', [self._ksk('other')])
        stubber.add_response(
            'enable_hosted_zone_dnssec',
            {'ChangeInfo': self._change_info()},
            {'HostedZoneId': 'z42'},
        )
        self._apply(provider, self._plan(zone, ['enable']))
        stubber.assert_no_pending_responses()
        provider._dnssec_log_ds.assert_called_once_with(zone)

    def test_dnssec_enable_activates_named_ksk(self):
        provider, stubber = self._provider()
        self._get_dnssec(
            stubber,
            'NOT_SIGNING',
            [self._ksk('other', 'INACTIVE'), self._ksk('octodns', 'INACTIVE')],
        )
        stubber.add_response(
            'activate_key_signing_key',
            {'ChangeInfo': self._change_info()},
            {'HostedZoneId': 'z42', 'Name': 'octodns'},
        )
        stubber.add_response(
            'enable_hosted_zone_dnssec',
            {'ChangeInfo': self._change_info()},
            {'HostedZoneId': 'z42'},
        )
        self._apply(provider, self._plan(self._zone(), ['enable']))
        stubber.assert_no_pending_responses()

    def test_dnssec_enable_creates_ksk(self):
        provider, stubber = self._provider(
            dnssec_kms_key_arn=self.ARN, dnssec_ksk_name='my_ksk'
        )
        self._get_dnssec(stubber, 'NOT_SIGNING', [self._ksk('xyz', 'INACTIVE')])
        stubber.add_response(
            'create_key_signing_key',
            {
                'ChangeInfo': self._change_info(),
                'KeySigningKey': {'Name': 'my_ksk'},
                'Location': 'https://route53.amazonaws.com/x',
            },
            {
                'CallerReference': ANY,
                'HostedZoneId': 'z42',
                'KeyManagementServiceArn': self.ARN,
                'Name': 'my_ksk',
                'Status': 'ACTIVE',
            },
        )
        stubber.add_response(
            'enable_hosted_zone_dnssec',
            {'ChangeInfo': self._change_info()},
            {'HostedZoneId': 'z42'},
        )
        self._apply(provider, self._plan(self._zone(), ['enable']))
        stubber.assert_no_pending_responses()

    def test_dnssec_enable_no_ksk_no_arn(self):
        provider, stubber = self._provider()
        self._get_dnssec(stubber, 'NOT_SIGNING')
        with self.assertRaises(Route53ProviderException) as ctx:
            self._apply(provider, self._plan(self._zone(), ['enable']))
        self.assertIn('dnssec_kms_key_arn', str(ctx.exception))
        stubber.assert_no_pending_responses()

    def test_dnssec_stop_signing(self):
        provider, stubber = self._provider()
        stubber.add_response(
            'disable_hosted_zone_dnssec',
            {'ChangeInfo': self._change_info()},
            {'HostedZoneId': 'z42'},
        )
        with self.assertLogs('Route53Provider[test]', 'INFO') as logs:
            self._apply(provider, self._plan(self._zone(), ['stop_signing']))
        self.assertTrue(any('keys are kept' in m for m in logs.output))
        stubber.assert_no_pending_responses()

    def test_dnssec_stop_signing_parent_ds(self):
        provider, stubber = self._provider()
        stubber.add_client_error(
            'disable_hosted_zone_dnssec',
            service_error_code='KeySigningKeyInParentDSRecord',
            service_message='parent has DS',
            http_status_code=400,
        )
        with self.assertRaises(Route53ProviderException) as ctx:
            self._apply(provider, self._plan(self._zone(), ['stop_signing']))
        self.assertIn('at its parent', str(ctx.exception))
        self.assertIsInstance(ctx.exception.__cause__, ClientError)

    def test_dnssec_stop_signing_other_error(self):
        provider, stubber = self._provider()
        stubber.add_client_error(
            'disable_hosted_zone_dnssec',
            service_error_code='AccessDenied',
            service_message='nope',
            http_status_code=403,
        )
        with self.assertRaises(ClientError) as ctx:
            self._apply(provider, self._plan(self._zone(), ['stop_signing']))
        self.assertEqual(
            'AccessDenied', ctx.exception.response['Error']['Code']
        )

    def _enable_stubs(self, stubber):
        self._get_dnssec(stubber, 'NOT_SIGNING', [self._ksk()])
        stubber.add_response(
            'enable_hosted_zone_dnssec',
            {'ChangeInfo': self._change_info()},
            {'HostedZoneId': 'z42'},
        )

    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_dnssec_enable_logs_ds(self):
        # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
        provider, stubber = self._provider()
        self._enable_stubs(stubber)
        # core's DS logging looks the state up, then the keys
        self._get_dnssec(stubber, 'SIGNING', [self._ksk()])
        self._get_dnssec(
            stubber,
            'SIGNING',
            [self._ksk(DNSKEYRecord=self.DNSKEY, DSRecord=self.DS)],
        )
        with self.assertLogs('Route53Provider[test]', 'INFO') as logs:
            self._apply(provider, self._plan(self._zone(), ['enable']))
        self.assertTrue(
            any(self.KSK_DIGEST.lower() in m.lower() for m in logs.output)
        )
        stubber.assert_no_pending_responses()

    @skipIf(not octodns_supports_dnssec, 'octoDNS without DNSSEC support')
    def test_dnssec_enable_ds_not_ready(self):
        # TODO(dnssec): remove this skip once octodns core with DNSSEC support is released
        provider, stubber = self._provider()
        self._enable_stubs(stubber)
        # still NOT_SIGNING right after enabling
        self._get_dnssec(stubber, 'NOT_SIGNING', [self._ksk()])
        with self.assertLogs('Route53Provider[test]', 'INFO') as logs:
            self._apply(provider, self._plan(self._zone(), ['enable']))
        self.assertTrue(any('not ready' in m for m in logs.output))
        self.assertFalse(
            any(self.KSK_DIGEST.lower() in m.lower() for m in logs.output)
        )
        stubber.assert_no_pending_responses()

    def test_dnssec_enable_ksk_not_ready(self):
        for ksks, expect_create in (
            ([self._ksk(status='INACTIVE')], False),
            ([], True),
        ):
            for code in (
                'KeySigningKeyWithActiveStatusNotFound',
                'ConcurrentModification',
            ):
                provider, stubber = self._provider(dnssec_kms_key_arn=self.ARN)
                provider._dnssec_log_ds = Mock()
                self._get_dnssec(stubber, 'NOT_SIGNING', ksks)
                if expect_create:
                    stubber.add_response(
                        'create_key_signing_key',
                        {
                            'ChangeInfo': self._change_info(),
                            'KeySigningKey': {'Name': 'octodns'},
                            'Location': 'https://route53.amazonaws.com/x',
                        },
                        {
                            'CallerReference': ANY,
                            'HostedZoneId': 'z42',
                            'KeyManagementServiceArn': self.ARN,
                            'Name': 'octodns',
                            'Status': 'ACTIVE',
                        },
                    )
                else:
                    stubber.add_response(
                        'activate_key_signing_key',
                        {'ChangeInfo': self._change_info()},
                        {'HostedZoneId': 'z42', 'Name': 'octodns'},
                    )
                stubber.add_client_error(
                    'enable_hosted_zone_dnssec',
                    service_error_code=code,
                    service_message='not yet',
                    http_status_code=400,
                )
                with self.assertLogs(
                    'Route53Provider[test]', 'WARNING'
                ) as logs:
                    self._apply(provider, self._plan(self._zone(), ['enable']))
                self.assertTrue(any('not ready yet' in m for m in logs.output))
                provider._dnssec_log_ds.assert_not_called()
                stubber.assert_no_pending_responses()

        # the next sync only enables, using the now active key
        provider, stubber = self._provider()
        provider._dnssec_log_ds = Mock()
        self._get_dnssec(stubber, 'NOT_SIGNING', [self._ksk()])
        stubber.add_response(
            'enable_hosted_zone_dnssec',
            {'ChangeInfo': self._change_info()},
            {'HostedZoneId': 'z42'},
        )
        self._apply(provider, self._plan(self._zone(), ['enable']))
        provider._dnssec_log_ds.assert_called_once()
        stubber.assert_no_pending_responses()

    def test_dnssec_enable_errors_raised(self):
        # other errors, and those two for a key we didn't just make active
        for ksks, code in (
            ([self._ksk()], 'KeySigningKeyWithActiveStatusNotFound'),
            ([self._ksk()], 'ConcurrentModification'),
            ([self._ksk()], 'AccessDenied'),
            ([self._ksk(status='INACTIVE')], 'AccessDenied'),
        ):
            provider, stubber = self._provider()
            self._get_dnssec(stubber, 'NOT_SIGNING', ksks)
            if ksks[0]['Status'] == 'INACTIVE':
                stubber.add_response(
                    'activate_key_signing_key',
                    {'ChangeInfo': self._change_info()},
                    {'HostedZoneId': 'z42', 'Name': 'octodns'},
                )
            stubber.add_client_error(
                'enable_hosted_zone_dnssec',
                service_error_code=code,
                service_message='nope',
                http_status_code=400,
            )
            with self.assertRaises(ClientError) as ctx:
                self._apply(provider, self._plan(self._zone(), ['enable']))
            self.assertEqual(code, ctx.exception.response['Error']['Code'])


class DummyProvider(object):
    def get_health_check_id(self, *args, **kwargs):
        return None


class TestRoute53Records(TestCase):
    existing = Zone('unit.tests.', [])
    record_a = Record.new(
        existing, '', {'ttl': 99, 'type': 'A', 'values': ['9.9.9.9']}
    )

    def test_value_fors(self):
        route53_record = _Route53Record(None, self.record_a, False)

        for value in (None, '', 'foo', 'bar', '1.2.3.4'):
            converted = route53_record._value_convert_value(
                value, self.record_a
            )
            self.assertEqual(value, converted)

        record_txt = Record.new(
            self.existing,
            'txt',
            {'ttl': 98, 'type': 'TXT', 'value': 'Not Important'},
        )

        # We don't really have to test the details fo chunked_value as that's
        # tested elsewhere, we just need to make sure that it's plumbed up and
        # working
        self.assertEqual(
            '"Not Important"',
            route53_record._value_convert_quoted(
                record_txt.values[0], record_txt
            ),
        )

    def test_route53_record(self):
        a = _Route53Record(None, self.record_a, False)
        self.assertEqual(a, a)
        b = _Route53Record(
            None,
            Record.new(
                self.existing,
                '',
                {'ttl': 32, 'type': 'A', 'values': ['8.8.8.8', '1.1.1.1']},
            ),
            False,
        )
        self.assertEqual(b, b)
        c = _Route53Record(
            None,
            Record.new(
                self.existing,
                'other',
                {'ttl': 99, 'type': 'A', 'values': ['9.9.9.9']},
            ),
            False,
        )
        self.assertEqual(c, c)
        d = _Route53Record(
            None,
            Record.new(
                self.existing,
                '',
                {
                    'ttl': 42,
                    'type': 'MX',
                    'value': {'preference': 10, 'exchange': 'foo.bar.'},
                },
            ),
            False,
        )
        self.assertEqual(d, d)

        # Same fqdn & type is same record
        self.assertEqual(a, b)
        # Same name & different type is not the same
        self.assertNotEqual(a, d)
        # Different name & same type is not the same
        self.assertNotEqual(a, c)

        # Same everything, different class is not the same
        alias = Route53AliasRecord(
            self.existing,
            '',
            {'values': [{'name': 'something', 'type': 'A'}], 'ttl': 99},
        )
        e = _Route53Alias(None, 'z42', alias, alias.values[0], True)
        self.assertNotEqual(a, e)

        # Make sure it doesn't blow up
        a.__repr__()
        e.__repr__()

    def test_route53_record_ordering(self):
        # Matches
        a = _Route53Record(None, self.record_a, False)
        b = _Route53Record(None, self.record_a, False)
        self.assertTrue(a == b)
        self.assertFalse(a != b)
        self.assertFalse(a < b)
        self.assertTrue(a <= b)
        self.assertFalse(a > b)
        self.assertTrue(a >= b)

        # Change the fqdn is greater
        fqdn = _Route53Record(None, self.record_a, False, fqdn_override='other')
        self.assertFalse(a == fqdn)
        self.assertTrue(a != fqdn)
        self.assertFalse(a < fqdn)
        self.assertFalse(a <= fqdn)
        self.assertTrue(a > fqdn)
        self.assertTrue(a >= fqdn)

        # Other class
        alias = Route53AliasRecord(
            zone,
            'alias',
            {
                'values': [
                    {'name': 'something', 'type': 'A'},
                    {'name': None, 'type': 'AAAA'},
                ],
                'ttl': 42,
            },
        )
        alias = _Route53Alias(None, 'z42', alias, alias.values[0], True)
        self.assertFalse(a == alias)
        self.assertTrue(a != alias)
        self.assertFalse(a < alias)
        self.assertFalse(a <= alias)
        self.assertTrue(a > alias)
        self.assertTrue(a >= alias)

    def test_dynamic_value_delete(self):
        provider = DummyProvider()
        geo = _Route53DynamicValue(
            provider, self.record_a, 'iad', '2.2.2.2', 1, 'obey', 0, False
        )

        rrset = {
            'HealthCheckId': 'x12346z',
            'Name': '_octodns-iad-value.unit.tests.',
            'ResourceRecords': [{'Value': '2.2.2.2'}],
            'SetIdentifier': 'iad-000',
            'TTL': 99,
            'Type': 'A',
            'Weight': 1,
        }

        candidates = [
            # Empty, will test no SetIdentifier
            {},
            # Non-matching
            {'SetIdentifier': 'not-a-match'},
            # Same set-id, different name
            {'Name': 'not-a-match', 'SetIdentifier': 'x12346z'},
            rrset,
        ]

        # Provide a matching rrset so that we'll just use it for the delete
        # rathr than building up an almost identical one, note the way we'll
        # know that we got the one we passed in is that it'll have a
        # HealthCheckId and one that was created wouldn't since DummyProvider
        # stubs out the lookup for them
        mod = geo.mod('DELETE', candidates)
        self.assertEqual('x12346z', mod['ResourceRecordSet']['HealthCheckId'])

        # If we don't provide the candidate rrsets we get back exactly what we
        # put in minus the healthcheck
        del rrset['HealthCheckId']
        mod = geo.mod('DELETE', [])
        self.assertEqual(rrset, mod['ResourceRecordSet'])

    def test_dynamic_value_delete_wildcard(self):
        # Route53 returns the `*` in wildcard names octal escaped as `\052`
        wildcard = Record.new(
            self.existing, '*', {'ttl': 99, 'type': 'A', 'values': ['2.2.2.2']}
        )
        value = _Route53DynamicValue(
            DummyProvider(), wildcard, 'iad', '2.2.2.2', 1, 'obey', 0, False
        )
        self.assertEqual('_octodns-iad-value.*.unit.tests.', value.fqdn)

        rrset = {
            'HealthCheckId': 'x12346z',
            'Name': '_octodns-iad-value.\\052.unit.tests.',
            'ResourceRecords': [{'Value': '2.2.2.2'}],
            'SetIdentifier': 'iad-000',
            'TTL': 99,
            'Type': 'A',
            'Weight': 1,
        }

        # The live rrset is found, DummyProvider doesn't have a health check
        # to offer so the only way to get the id is via the rrset
        mod = value.mod('DELETE', [rrset])
        self.assertEqual({'Action': 'DELETE', 'ResourceRecordSet': rrset}, mod)

    def test_new_dynamic(self):
        provider = Route53Provider('test', 'abc', '123')

        # Just so boto won't try and make any calls
        stubber = Stubber(provider._conn)
        stubber.activate()

        # We'll assume we create all healthchecks here, this functionality is
        # thoroughly tested elsewhere
        provider._health_checks = {}
        # When asked for a healthcheck return dummy info
        provider.get_health_check_id = lambda r, v, s, c: 'hc42'

        zone = Zone('unit.tests.', [])
        record = Record.new(zone, '', dynamic_record_data)

        # Convert a record into _Route53Records
        route53_records = _Route53Record.new(
            provider, record, 'z45', creating=True
        )
        self.assertEqual(18, len(route53_records))

        expected_mods = [r.mod('CREATE', []) for r in route53_records]
        # Sort so that we get a consistent order and don't rely on set ordering
        expected_mods.sort(key=_mod_keyer)

        # Convert the route53_records into mods
        self.assertEqual(
            [
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'HealthCheckId': 'hc42',
                        'Name': '_octodns-ap-southeast-1-value.unit.tests.',
                        'ResourceRecords': [{'Value': '1.4.1.1'}],
                        'SetIdentifier': 'ap-southeast-1-000',
                        'TTL': 60,
                        'Type': 'A',
                        'Weight': 2,
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'HealthCheckId': 'hc42',
                        'Name': '_octodns-ap-southeast-1-value.unit.tests.',
                        'ResourceRecords': [{'Value': '1.4.1.2'}],
                        'SetIdentifier': 'ap-southeast-1-001',
                        'TTL': 60,
                        'Type': 'A',
                        'Weight': 2,
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'Name': '_octodns-default-pool.unit.tests.',
                        'ResourceRecords': [
                            {'Value': '1.1.2.1'},
                            {'Value': '1.1.2.2'},
                        ],
                        'TTL': 60,
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'HealthCheckId': 'hc42',
                        'Name': '_octodns-eu-central-1-value.unit.tests.',
                        'ResourceRecords': [{'Value': '1.3.1.1'}],
                        'SetIdentifier': 'eu-central-1-000',
                        'TTL': 60,
                        'Type': 'A',
                        'Weight': 1,
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'HealthCheckId': 'hc42',
                        'Name': '_octodns-eu-central-1-value.unit.tests.',
                        'ResourceRecords': [{'Value': '1.3.1.2'}],
                        'SetIdentifier': 'eu-central-1-001',
                        'TTL': 60,
                        'Type': 'A',
                        'Weight': 1,
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'HealthCheckId': 'hc42',
                        'Name': '_octodns-us-east-1-value.unit.tests.',
                        'ResourceRecords': [{'Value': '1.5.1.1'}],
                        'SetIdentifier': 'us-east-1-000',
                        'TTL': 60,
                        'Type': 'A',
                        'Weight': 1,
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'HealthCheckId': 'hc42',
                        'Name': '_octodns-us-east-1-value.unit.tests.',
                        'ResourceRecords': [{'Value': '1.5.1.2'}],
                        'SetIdentifier': 'us-east-1-001',
                        'TTL': 60,
                        'Type': 'A',
                        'Weight': 1,
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-ap-southeast-1-value.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'Failover': 'PRIMARY',
                        'Name': '_octodns-ap-southeast-1-pool.unit.tests.',
                        'SetIdentifier': 'ap-southeast-1-Primary',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-eu-central-1-value.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'Failover': 'PRIMARY',
                        'Name': '_octodns-eu-central-1-pool.unit.tests.',
                        'SetIdentifier': 'eu-central-1-Primary',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-us-east-1-value.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'Failover': 'PRIMARY',
                        'Name': '_octodns-us-east-1-pool.unit.tests.',
                        'SetIdentifier': 'us-east-1-Primary',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-us-east-1-pool.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'Failover': 'SECONDARY',
                        'Name': '_octodns-ap-southeast-1-pool.unit.tests.',
                        'SetIdentifier': 'ap-southeast-1-Secondary-us-east-1',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-us-east-1-pool.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'Failover': 'SECONDARY',
                        'Name': '_octodns-eu-central-1-pool.unit.tests.',
                        'SetIdentifier': 'eu-central-1-Secondary-us-east-1',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-default-pool.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'Failover': 'SECONDARY',
                        'Name': '_octodns-us-east-1-pool.unit.tests.',
                        'SetIdentifier': 'us-east-1-Secondary-default',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-ap-southeast-1-pool.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'GeoLocation': {'CountryCode': 'CN'},
                        'Name': 'unit.tests.',
                        'SetIdentifier': '0-ap-southeast-1-AS-CN',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-ap-southeast-1-pool.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'GeoLocation': {'CountryCode': 'JP'},
                        'Name': 'unit.tests.',
                        'SetIdentifier': '0-ap-southeast-1-AS-JP',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-eu-central-1-pool.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'GeoLocation': {'ContinentCode': 'EU'},
                        'Name': 'unit.tests.',
                        'SetIdentifier': '1-eu-central-1-EU',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-eu-central-1-pool.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'GeoLocation': {
                            'CountryCode': 'US',
                            'SubdivisionCode': 'FL',
                        },
                        'Name': 'unit.tests.',
                        'SetIdentifier': '1-eu-central-1-NA-US-FL',
                        'Type': 'A',
                    },
                },
                {
                    'Action': 'CREATE',
                    'ResourceRecordSet': {
                        'AliasTarget': {
                            'DNSName': '_octodns-us-east-1-pool.unit.tests.',
                            'EvaluateTargetHealth': True,
                            'HostedZoneId': 'z45',
                        },
                        'GeoLocation': {'CountryCode': '*'},
                        'Name': 'unit.tests.',
                        'SetIdentifier': '2-us-east-1-None',
                        'Type': 'A',
                    },
                },
            ],
            expected_mods,
        )

        for route53_record in route53_records:
            # Smoke test stringification
            route53_record.__repr__()

    def test_dynamic_subnet_rule(self):
        provider = DummyProvider()
        zone = Zone('unit.tests.', [])
        record = Record.new(
            zone, '', {'ttl': 60, 'type': 'A', 'values': ['1.1.1.1']}
        )

        rule = _Route53DynamicSubnetRule(
            provider,
            'Z2',
            record,
            'internal',
            0,
            True,
            'col-1234',
            location_name='93997fe8a8121085',
        )

        self.assertEqual('0-internal-subnet', rule.identifer)
        self.assertEqual(
            '_octodns-internal-pool.unit.tests.', rule.target_dns_name
        )

        mod = rule.mod('CREATE', [])
        self.assertEqual('CREATE', mod['Action'])
        rrset = mod['ResourceRecordSet']
        self.assertEqual('unit.tests.', rrset['Name'])
        self.assertEqual('A', rrset['Type'])
        self.assertEqual('0-internal-subnet', rrset['SetIdentifier'])
        self.assertEqual(
            {
                'DNSName': '_octodns-internal-pool.unit.tests.',
                'EvaluateTargetHealth': True,
                'HostedZoneId': 'Z2',
            },
            rrset['AliasTarget'],
        )
        self.assertEqual(
            {'CollectionId': 'col-1234', 'LocationName': '93997fe8a8121085'},
            rrset['CidrRoutingConfig'],
        )

        # Test __hash__ - same identifer means same hash
        rule2 = _Route53DynamicSubnetRule(
            provider,
            'Z2',
            record,
            'internal',
            0,
            True,
            'col-1234',
            location_name='93997fe8a8121085',
        )
        self.assertEqual(hash(rule), hash(rule2))

        # Test __repr__
        repr_str = repr(rule)
        self.assertIn('_Route53DynamicSubnetRule', repr_str)
        self.assertIn('unit.tests.', repr_str)

    def test_new_dynamic_subnets(self):
        provider = Route53Provider('test', 'abc', '123')
        stubber = Stubber(provider._conn)
        stubber.activate()

        provider._health_checks = {}
        provider.get_health_check_id = lambda r, v, s, c: 'hc42'

        zone = Zone('unit.tests.', [])
        subnet_record_data = {
            'dynamic': {
                'pools': {
                    'internal': {
                        'values': [
                            {'weight': 1, 'value': '10.0.0.1', 'status': 'up'}
                        ]
                    },
                    'external': {
                        'values': [
                            {'weight': 1, 'value': '2.2.2.2', 'status': 'up'}
                        ]
                    },
                },
                'rules': [
                    {
                        'pool': 'internal',
                        'subnets': ['10.0.0.0/8', '172.16.0.0/12'],
                    },
                    {'pool': 'external'},
                ],
            },
            'ttl': 60,
            'type': 'A',
            'values': ['1.1.2.1', '1.1.2.2'],
        }
        record = Record.new(zone, '', subnet_record_data)

        route53_records = _Route53Record.new(
            provider, record, 'z45', creating=True, collection_id='col-1234'
        )

        expected_mods = [r.mod('CREATE', []) for r in route53_records]
        expected_mods.sort(key=_mod_keyer)

        # Should have:
        # 1 default pool + 2 pool values + 2 pool primaries + 2 pool
        # secondaries + 1 subnet rule + 1 subnet catchall = 9
        self.assertEqual(9, len(route53_records))

        # Verify there are 2 CidrRoutingConfig mods (subnet rule + catchall)
        cidr_mods = [
            m
            for m in expected_mods
            if 'CidrRoutingConfig' in m['ResourceRecordSet']
        ]
        self.assertEqual(2, len(cidr_mods))

        # Find the subnet rule and the catchall by LocationName
        subnet_rule = [
            m
            for m in cidr_mods
            if m['ResourceRecordSet']['CidrRoutingConfig']['LocationName']
            != '*'
        ]
        catchall = [
            m
            for m in cidr_mods
            if m['ResourceRecordSet']['CidrRoutingConfig']['LocationName']
            == '*'
        ]
        self.assertEqual(1, len(subnet_rule))
        self.assertEqual(1, len(catchall))

        cidr_rrset = subnet_rule[0]['ResourceRecordSet']
        self.assertEqual(
            {'CollectionId': 'col-1234', 'LocationName': '0d6919570ce514c0'},
            cidr_rrset['CidrRoutingConfig'],
        )
        self.assertEqual('0-internal-subnet', cidr_rrset['SetIdentifier'])

        # Verify the catchall uses CidrRoutingConfig with LocationName '*'
        catchall_rrset = catchall[0]['ResourceRecordSet']
        self.assertEqual(
            {'CollectionId': 'col-1234', 'LocationName': '*'},
            catchall_rrset['CidrRoutingConfig'],
        )
        self.assertEqual('1-external-subnet', catchall_rrset['SetIdentifier'])

        # Verify no GeoLocation mods exist (all routing is CIDR-based)
        geo_mods = [
            m for m in expected_mods if 'GeoLocation' in m['ResourceRecordSet']
        ]
        self.assertEqual(0, len(geo_mods))

        # Smoke test repr
        for route53_record in route53_records:
            route53_record.__repr__()


class TestModKeyer(TestCase):
    def test_mod_keyer(self):
        # First "column" is the action priority for C/R/U

        # Deletes come first
        self.assertEqual(
            (0, 0, 'something'),
            _mod_keyer(
                {'Action': 'DELETE', 'ResourceRecordSet': {'Name': 'something'}}
            ),
        )

        # Creates come next
        self.assertEqual(
            (1, 0, 'another'),
            _mod_keyer(
                {'Action': 'CREATE', 'ResourceRecordSet': {'Name': 'another'}}
            ),
        )

        # Upserts are the same as creates
        self.assertEqual(
            (1, 0, 'last'),
            _mod_keyer(
                {'Action': 'UPSERT', 'ResourceRecordSet': {'Name': 'last'}}
            ),
        )

        # Second "column" value records tested above

        # AliasTarget primary second (to value)
        self.assertEqual(
            (0, -1, 'thing'),
            _mod_keyer(
                {
                    'Action': 'DELETE',
                    'ResourceRecordSet': {
                        'AliasTarget': 'some-target',
                        'Failover': 'PRIMARY',
                        'Name': 'thing',
                    },
                }
            ),
        )

        self.assertEqual(
            (1, 1, 'thing'),
            _mod_keyer(
                {
                    'Action': 'UPSERT',
                    'ResourceRecordSet': {
                        'AliasTarget': 'some-target',
                        'Failover': 'PRIMARY',
                        'Name': 'thing',
                    },
                }
            ),
        )

        # AliasTarget secondary third
        self.assertEqual(
            (0, -2, 'thing'),
            _mod_keyer(
                {
                    'Action': 'DELETE',
                    'ResourceRecordSet': {
                        'AliasTarget': 'some-target',
                        'Failover': 'SECONDARY',
                        'Name': 'thing',
                    },
                }
            ),
        )

        self.assertEqual(
            (1, 2, 'thing'),
            _mod_keyer(
                {
                    'Action': 'UPSERT',
                    'ResourceRecordSet': {
                        'AliasTarget': 'some-target',
                        'Failover': 'SECONDARY',
                        'Name': 'thing',
                    },
                }
            ),
        )

        # GeoLocation fourth
        self.assertEqual(
            (0, -3, 'some-id'),
            _mod_keyer(
                {
                    'Action': 'DELETE',
                    'ResourceRecordSet': {
                        'GeoLocation': 'some-target',
                        'SetIdentifier': 'some-id',
                    },
                }
            ),
        )

        self.assertEqual(
            (1, 3, 'some-id'),
            _mod_keyer(
                {
                    'Action': 'UPSERT',
                    'ResourceRecordSet': {
                        'GeoLocation': 'some-target',
                        'SetIdentifier': 'some-id',
                    },
                }
            ),
        )

        # CidrRoutingConfig has same priority as GeoLocation
        self.assertEqual(
            (0, -3, 'cidr-id'),
            _mod_keyer(
                {
                    'Action': 'DELETE',
                    'ResourceRecordSet': {
                        'CidrRoutingConfig': {
                            'CollectionId': 'col-1',
                            'LocationName': 'r0',
                        },
                        'SetIdentifier': 'cidr-id',
                    },
                }
            ),
        )

        self.assertEqual(
            (1, 3, 'cidr-id'),
            _mod_keyer(
                {
                    'Action': 'UPSERT',
                    'ResourceRecordSet': {
                        'CidrRoutingConfig': {
                            'CollectionId': 'col-1',
                            'LocationName': 'r0',
                        },
                        'SetIdentifier': 'cidr-id',
                    },
                }
            ),
        )

        # The third "column" has already been tested above, Name/SetIdentifier


zone = Zone('unit.tests.', [])
records = {
    'root': Record.new(
        zone,
        '_deadbeef',
        {
            'ttl': 30,
            'type': 'CNAME',
            'value': '_0123456789abcdef.acm-validations.aws.',
        },
    ),
    'sub': Record.new(
        zone,
        '_deadbeef.sub',
        {
            'ttl': 30,
            'type': 'CNAME',
            'value': '_0123456789abcdef.acm-validations.aws.',
        },
    ),
    'not-cname': Record.new(
        zone, '_deadbeef.not-cname', {'ttl': 30, 'type': 'AAAA', 'value': '::1'}
    ),
    'not-acm': Record.new(
        zone,
        '_not-acm',
        {'ttl': 30, 'type': 'CNAME', 'value': 'localhost.unit.tests.'},
    ),
}


class TestAwsAcmMangingProcessor(TestCase):
    def test_process_zones(self):
        acm = AwsAcmMangingProcessor('acm')

        source = Zone(zone.name, [])
        # Unrelated stuff that should be untouched
        source.add_record(records['not-cname'])
        source.add_record(records['not-acm'])
        # ACM records that should be ignored
        source.add_record(records['root'])
        source.add_record(records['sub'])

        got = acm.process_source_zone(source)
        self.assertEqual(
            ['_deadbeef.not-cname', '_not-acm'],
            sorted([r.name for r in got.records]),
        )

        existing = Zone(zone.name, [])
        # Unrelated stuff that should be untouched
        existing.add_record(records['not-cname'])
        existing.add_record(records['not-acm'])
        # Stuff that will be ignored
        existing.add_record(records['root'])
        existing.add_record(records['sub'])

        got = acm.process_target_zone(existing)
        self.assertEqual(
            ['_deadbeef.not-cname', '_not-acm'],
            sorted([r.name for r in got.records]),
        )


class TestRoute53AliasRecord(TestCase):
    def test_basics(self):
        alias = Route53AliasRecord(
            zone,
            'alias',
            {
                'values': [
                    {'name': 'something', 'type': 'A'},
                    {'name': '', 'type': 'AAAA'},
                ],
                'ttl': 42,
            },
        )

        v0 = alias.values[0]
        v1 = alias.values[1]

        self.assertEqual(
            _Route53AliasValue(
                {
                    'evaluate-target-health': False,
                    'hosted-zone-id': None,
                    'name': 'something',
                    'type': 'A',
                }
            ),
            v0.data,
        )

        self.assertTrue('evaluate-target-health' in v0.data)
        self.assertTrue('hosted-zone-id' in v0.data)

        self.assertEqual(hash(v0), hash(v0))
        self.assertEqual(hash(v1), hash(v1))
        self.assertNotEqual(hash(v0), hash(v1))
        self.assertNotEqual(hash(v1), hash(v0))

        # make sure this doesn't blow up
        v0.__repr__()

        # No type
        self.assertEqual(['missing type'], _validate_alias({}))

        # service alias w/o hosted-zone-id
        self.assertEqual(
            ['service alias without hosted-zone-id'],
            _validate_alias(
                {
                    'name': 'foo.bar.amazonaws.com.cn',
                    'type': Route53AliasRecord._type,
                }
            ),
        )

        # local zone alias with hosted-zone-id
        self.assertEqual(
            ['hosted-zone-id on a non-service value'],
            _validate_alias(
                {
                    'name': 'www',
                    'hosted-zone-id': 'bad',
                    'type': Route53AliasRecord._type,
                }
            ),
        )

        # valid local zone
        self.assertEqual([], _validate_alias({'name': 'name', 'type': 'A'}))

        # valid service
        self.assertEqual(
            [],
            _validate_alias(
                {
                    'name': 'foo.bar.amazonaws.com.cn',
                    'hosted-zone-id': 'good',
                    'type': 'A',
                }
            ),
        )

        # valid service (cloudfront)
        self.assertEqual(
            [],
            _validate_alias(
                {
                    'name': 'foo.bar.cloudfront.net.',
                    'hosted-zone-id': 'good',
                    'type': 'A',
                }
            ),
        )

        # valid service (awsglobalaccelerator)
        self.assertEqual(
            [],
            _validate_alias(
                {
                    'name': 'foo.awsglobalaccelerator.com.',
                    'hosted-zone-id': 'good',
                    'type': 'A',
                }
            ),
        )

        # valid service (vpc lattice service & resource endpoint)
        for name in (
            'foo-0123456789abcdef0.1234abc.vpc-lattice-svcs.us-east-1.on.aws.',
            'vpce-0123456789abcdef0.rcfg-0123456789abcdef0.1234abc.vpc-lattice-rsc.us-east-1.on.aws.',
        ):
            self.assertEqual(
                [],
                _validate_alias(
                    {'name': name, 'hosted-zone-id': 'good', 'type': 'A'}
                ),
            )
            self.assertEqual(
                ['service alias without hosted-zone-id'],
                _validate_alias({'name': name, 'type': 'A'}),
            )

        # valid service (elasticbeanstalk)
        self.assertEqual(
            [],
            _validate_alias(
                {
                    'name': 'foo.bar.elasticbeanstalk.com.',
                    'hosted-zone-id': 'good',
                    'type': 'A',
                }
            ),
        )

    def test_route53_record_conversion(self):
        alias = Route53AliasRecord(
            zone,
            'alias',
            {
                'values': [
                    {'name': 'something', 'type': 'A'},
                    {'name': None, 'type': 'AAAA'},
                ],
                'ttl': 42,
            },
        )

        r53a0 = _Route53Alias(None, 'z42', alias, alias.values[0], True)
        self.assertEqual(
            {
                'Action': 'create',
                'ResourceRecordSet': {
                    'AliasTarget': {
                        'DNSName': 'something.unit.tests.',
                        'EvaluateTargetHealth': False,
                        'HostedZoneId': 'z42',
                    },
                    'Name': 'alias.unit.tests.',
                    'Type': 'A',
                },
            },
            r53a0.mod('create', None),
        )
        r53a1 = _Route53Alias(None, 'z42', alias, alias.values[1], True)
        self.assertEqual(
            {
                'Action': 'create',
                'ResourceRecordSet': {
                    'AliasTarget': {
                        'DNSName': 'unit.tests.',
                        'EvaluateTargetHealth': False,
                        'HostedZoneId': 'z42',
                    },
                    'Name': 'alias.unit.tests.',
                    'Type': 'AAAA',
                },
            },
            r53a1.mod('create', None),
        )

        self.assertEqual(hash(r53a0), hash(r53a0))
        self.assertEqual(hash(r53a1), hash(r53a1))
        self.assertNotEqual(hash(r53a0), hash(r53a1))
        self.assertNotEqual(hash(r53a1), hash(r53a0))

        # doesn't blow up
        r53a0.__repr__()

    def test_vpc_lattice_round_trip(self):
        name = 'vpce-0123456789abcdef0.rcfg-0123456789abcdef0.1234abc.vpc-lattice-rsc.us-east-1.on.aws.'
        value = {
            'evaluate-target-health': True,
            'hosted-zone-id': 'Z42',
            'name': name,
            'type': 'A',
        }
        alias = Record.new(
            zone,
            'alias',
            {'type': Route53AliasRecord._type, 'ttl': 42, 'value': value},
        )

        # target is used as-is, zone name isn't appended, and the service's
        # hosted zone id is used rather than the record's zone's
        r53a = list(_Route53Record.new(None, alias, 'z-ours', True))[0]
        rrset = r53a.mod('CREATE', None)['ResourceRecordSet']
        self.assertEqual(
            {
                'DNSName': name,
                'EvaluateTargetHealth': True,
                'HostedZoneId': 'Z42',
            },
            rrset['AliasTarget'],
        )

        # and it comes back from the API unchanged
        provider = Route53Provider('test', 'abc', '123')
        data = provider._data_for_route53_alias([rrset], zone.name)
        self.assertEqual([value], data['values'])
