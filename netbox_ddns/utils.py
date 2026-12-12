from typing import TYPE_CHECKING, Optional

import dns.rdatatype
import dns.resolver

if TYPE_CHECKING:
    from netbox_ddns.models import Zone


def _find_zone_for_dns_name(dns_name: str, zones_by_name: dict) -> Optional['Zone']:
    """In-memory zone lookup."""
    parts = dns_name.lower().rstrip('.').split('.')
    for i in range(len(parts)):
        candidate = '.'.join(parts[i:])
        for suffix in (candidate + '.', candidate):
            if suffix in zones_by_name:
                return zones_by_name[suffix]
    return None


def get_zones_by_name(user) -> dict:
    """Zones the user may view, keyed by name with and without the trailing dot."""
    from netbox_ddns.models import Zone

    zones_by_name = {}
    for zone in Zone.objects.restrict(user, 'view'):
        zones_by_name[zone.name] = zone
        zones_by_name[zone.name.rstrip('.')] = zone
    return zones_by_name


def normalize_fqdn(dns_name: str) -> str:
    if not dns_name:
        return ''

    return dns_name.lower().rstrip('.') + '.'


def get_soa(dns_name: str) -> str:
    parts = dns_name.rstrip('.').split('.')
    for i in range(len(parts)):
        zone_name = normalize_fqdn('.'.join(parts[i:]))

        try:
            dns.resolver.query(zone_name, dns.rdatatype.SOA)
            return zone_name
        except dns.resolver.NoAnswer:
            # The name exists, but has no SOA. Continue one level further up
            continue
        except dns.resolver.NXDOMAIN as e:
            # Look for a SOA record in the authority section
            for query, response in e.responses().items():
                for rrset in response.authority:
                    if rrset.rdtype == dns.rdatatype.SOA:
                        return rrset.name.to_text()
