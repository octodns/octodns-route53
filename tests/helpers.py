#
#
#

from contextlib import contextmanager
from unittest.mock import patch

from octodns.provider import SupportsException
from octodns.provider.base import BaseProvider
from octodns.record import Record

# octodns config for each way a record can be unmanaged by the provider with id
# `test`
UNMANAGED = ({'ignored': True}, {'excluded': ['test']}, {'included': ['other']})

_FLAG = 'octodns_route53.provider._HAS_MANAGED_BY'


# Record.managed_by and the record argument to supports_warn_or_except arrived
# after octoDNS 1.23.0, these two stand in for them on older versions. They and
# the context managers below can be removed once octodns>1.23.0 is the minimum
# required version.
def _managed_by(record, target_id):
    if record.ignored or target_id in record.excluded:
        return False
    return not record.included or target_id in record.included


def _supports_warn_or_except(provider, msg, fallback, record=None):
    if record is not None and not record.managed_by(provider.id):
        provider.log.debug('%s; %s, not managed by this target', msg, fallback)
        return
    if provider.strict_supports:
        raise SupportsException(f'{provider.id}: {msg}')
    provider.log.warning('%s; %s', msg, fallback)


@contextmanager
def with_managed_by():
    if hasattr(Record, 'managed_by'):
        # leave the flag alone so that its detection is tested too
        yield
    else:
        with (
            patch(_FLAG, True),
            patch.object(Record, 'managed_by', _managed_by, create=True),
            patch.object(
                BaseProvider,
                'supports_warn_or_except',
                _supports_warn_or_except,
            ),
        ):
            yield


@contextmanager
def without_managed_by():
    with patch(_FLAG, False):
        yield
