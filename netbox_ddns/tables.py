import django_tables2 as tables
from django_tables2 import LinkColumn

from django.utils.html import format_html
from ipam.tables import IPAddressTable

from netbox_ddns.models import ExtraDNSName, Server, ReverseZone, Zone
from netbox_ddns.utils import _find_zone_for_dns_name, get_zones_by_name

from netbox.tables import NetBoxTable

FORWARD_DNS = """
    {% if record.forward_action is not None %}
        {{ record.get_forward_action_display }}:
        {{ record.get_forward_rcode_html_display }}
    {% else %}
        <span class="text-muted">Not created</span>
    {% endif %}
"""

# accessor 'dnsstatus' is a reverse OneToOne: NetBoxTable prefetches it, so no N+1.
DNS_STATUS = """
    {% if value and value.DIR_action is not None %}
        {{ value.get_DIR_action_display }}:
        {{ value.get_DIR_rcode_html_display }}
    {% else %}
        <span class="text-muted">Not created</span>
    {% endif %}
"""


class ReverseZoneTable(NetBoxTable):
    name = LinkColumn()
    server = tables.Column(linkify=True)

    class Meta(NetBoxTable.Meta):
        model = ReverseZone
        fields = ("id", "name", "prefix", "server", "ttl")


class ZoneTable(NetBoxTable):
    name = LinkColumn()
    server = tables.Column(linkify=True)

    class Meta(NetBoxTable.Meta):
        model = Zone
        fields = ("id", "name", "server", "ttl")


class ServerTable(NetBoxTable):
    server = LinkColumn()

    class Meta(NetBoxTable.Meta):
        model = Server
        fields = ("id", "server", "server_port", "protocol", "tsig_key_name", "tsig_algorithm")


class ExtraDNSNameTable(NetBoxTable):
    ip_address = tables.Column(linkify=True)
    name = LinkColumn()
    forward_dns = tables.TemplateColumn(template_code=FORWARD_DNS)

    class Meta(NetBoxTable.Meta):
        model = ExtraDNSName
        fields = ('id', 'name', 'ip_address', 'last_update', 'forward_dns')


class ManagedIPAddressTable(IPAddressTable):
    """IP address table with the DDNS status of each address."""
    forward_dns = tables.TemplateColumn(
        accessor='dnsstatus', template_code=DNS_STATUS.replace("DIR", "forward"), orderable=False,
        verbose_name='Forward DNS',
    )
    reverse_dns = tables.TemplateColumn(
        accessor='dnsstatus', template_code=DNS_STATUS.replace("DIR", "reverse"), orderable=False,
        verbose_name='Reverse DNS',
    )

    class Meta(IPAddressTable.Meta):
        fields = IPAddressTable.Meta.fields + ('forward_dns', 'reverse_dns', 'actions')
        default_columns = ('address', 'dns_name', 'forward_dns', 'reverse_dns', 'actions')


class ManagedDNSNameTable(ManagedIPAddressTable):
    """Primary DNS names (IPAddress.dns_name) with the zone that manages them."""
    zone = tables.Column(accessor='dns_name', orderable=False, verbose_name='Zone')

    def render_zone(self, record):
        if not hasattr(self, '_zones_by_name'):
            self._zones_by_name = get_zones_by_name(self.context['request'].user)
        zone = _find_zone_for_dns_name(record.dns_name, self._zones_by_name)
        return format_html('<a href="{}">{}</a>', zone.get_absolute_url(), zone) if zone else '—'

    class Meta(ManagedIPAddressTable.Meta):
        fields = ManagedIPAddressTable.Meta.fields + ('zone',)
        default_columns = ('address', 'dns_name', 'zone', 'forward_dns', 'reverse_dns', 'actions')
        ordering = ('dns_name',)
