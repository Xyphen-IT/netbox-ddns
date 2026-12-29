from unittest.mock import Mock, patch

import dns.rcode
from django.core.exceptions import ValidationError
from django.test import TestCase
from netaddr import IPAddress

from netbox_ddns.background_tasks import create_reverse, delete_reverse
from netbox_ddns.forms import ReverseZoneForm
from netbox_ddns.models import ReverseZone, Server


def create_zone(prefix='192.0.2.0/24', **kwargs):
    server, _ = Server.objects.get_or_create(
        server='ns.example.com',
        tsig_key_name='key.',
        tsig_algorithm='hmac-sha256.',
        tsig_key='c2VjcmV0',
    )
    zone = ReverseZone(prefix=prefix, ttl=3600, server=server, **kwargs)
    zone.full_clean()
    zone.save()
    return ReverseZone.objects.get(pk=zone.pk)


class ReverseUpdateTestCase(TestCase):
    """Check the content of the DNS updates, without sending them."""

    def send(self, func, zone, address, dns_name='www.example.com.', rcode=dns.rcode.NOERROR):
        status, output = Mock(), []
        response = Mock(rcode=Mock(return_value=rcode))
        with (
            patch('netbox_ddns.background_tasks.get_soa', return_value=zone.name),
            patch('netbox_ddns.background_tasks.send_dns_update', return_value=response) as send,
        ):
            func(dns_name, IPAddress(address), status, output)
        update = send.call_args.args[0]
        self.assertEqual(status.reverse_rcode, rcode)
        return self.records(update.prerequisite), self.records(update.update), output

    @staticmethod
    def records(section):
        # An RRset without records and with class ANY means "delete the whole RRset"
        return [
            (
                rrset.name.to_text(),
                'delete' if rrset.deleting is not None else 'add',
                [rdata.to_text() for rdata in rrset],
            )
            for rrset in section
        ]

    def test_create_adds_ptr_by_default(self):
        prerequisite, update, _ = self.send(create_reverse, create_zone(), '192.0.2.10')
        self.assertEqual(prerequisite, [])
        self.assertEqual(update, [('10.2.0.192.in-addr.arpa.', 'add', ['www.example.com.'])])

    def test_create_replaces_ptr(self):
        _, update, _ = self.send(create_reverse, create_zone(replace_ptr=True), '192.0.2.10')
        self.assertEqual(update, [
            ('10.2.0.192.in-addr.arpa.', 'delete', []),
            ('10.2.0.192.in-addr.arpa.', 'add', ['www.example.com.']),
        ])

    def test_delete_removes_only_own_ptr(self):
        for replace_ptr in (False, True):
            with self.subTest(replace_ptr=replace_ptr):
                ReverseZone.objects.all().delete()
                zone = create_zone(replace_ptr=replace_ptr)
                prerequisite, update, _ = self.send(delete_reverse, zone, '192.0.2.10')
                self.assertEqual(prerequisite, [])
                self.assertEqual(update, [('10.2.0.192.in-addr.arpa.', 'delete', ['www.example.com.'])])

    def test_delete_restores_default_ptr(self):
        zone = create_zone(replace_ptr=True, default_ptr='host-{ip}.example.com')
        prerequisite, update, output = self.send(delete_reverse, zone, '192.0.2.10')
        self.assertEqual(prerequisite, [('10.2.0.192.in-addr.arpa.', 'add', ['www.example.com.'])])
        self.assertEqual(update, [
            ('10.2.0.192.in-addr.arpa.', 'delete', []),
            ('10.2.0.192.in-addr.arpa.', 'add', ['host-192-0-2-10.example.com.']),
        ])
        self.assertIn('successful', output[0])

    def test_delete_reports_ptr_changed_elsewhere(self):
        zone = create_zone(replace_ptr=True, default_ptr='host-{ip}.example.com')
        _, _, output = self.send(delete_reverse, zone, '192.0.2.10', rcode=dns.rcode.NXRRSET)
        self.assertIn('NXRRSET', output[0])

    def test_ipv6(self):
        zone = create_zone('2001:db8::/32', replace_ptr=True, default_ptr='{ip}.example.com')
        _, update, _ = self.send(delete_reverse, zone, '2001:db8::1')
        self.assertEqual(update[1][2], ['2001-0db8-0000-0000-0000-0000-0000-0001.example.com.'])

    def test_most_specific_zone_is_used(self):
        create_zone('192.0.0.0/16', replace_ptr=True, default_ptr='wide-{ip}.example.com')
        zone = create_zone(replace_ptr=True, default_ptr='narrow-{ip}.example.com')
        _, update, _ = self.send(delete_reverse, zone, '192.0.2.10')
        self.assertEqual(update[1][2], ['narrow-192-0-2-10.example.com.'])


class DefaultPTRTestCase(TestCase):
    def test_settings_are_off_by_default(self):
        zone = create_zone()
        self.assertFalse(zone.replace_ptr)
        self.assertEqual(zone.get_default_ptr(IPAddress('192.0.2.10')), '')

    def test_placeholders(self):
        address = IPAddress('192.0.2.10')
        for template, expected in (
            ('host-{ip}.example.com', 'host-192-0-2-10.example.com.'),
            ('static-{d}-{c}-{b}-{a}.example.com.', 'static-10-2-0-192.example.com.'),
            ('unused.example.com', 'unused.example.com.'),
        ):
            with self.subTest(template=template):
                zone = ReverseZone(default_ptr=template)
                self.assertEqual(zone.get_default_ptr(address), expected)

    def test_invalid_settings(self):
        for kwargs in (
            {'default_ptr': 'host-{ip}.example.com'},  # without replace_ptr
            {'replace_ptr': True, 'default_ptr': 'host-{unknown}.example.com'},
            {'replace_ptr': True, 'default_ptr': 'host-{ip.example.com'},
            {'replace_ptr': True, 'default_ptr': 'host {ip}.example.com'},
            {'replace_ptr': True, 'default_ptr': '{a}.example.com', 'prefix': '2001:db8::/32'},
        ):
            with self.subTest(**kwargs), self.assertRaises(ValidationError) as cm:
                create_zone(**kwargs)
            self.assertIn('default_ptr', cm.exception.message_dict)

    def test_form(self):
        server = create_zone('198.51.100.0/24').server
        form = ReverseZoneForm(data={
            'prefix': '192.0.2.0/24',
            'ttl': 3600,
            'server': server.pk,
            'replace_ptr': True,
            'default_ptr': 'host-{ip}.example.com',
        })
        self.assertTrue(form.is_valid(), form.errors)
        zone = form.save()
        self.assertTrue(zone.replace_ptr)
        self.assertEqual(zone.default_ptr, 'host-{ip}.example.com')
