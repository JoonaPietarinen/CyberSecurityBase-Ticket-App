import hashlib
import os
from io import StringIO
from pathlib import Path

from django.conf import settings
from django.contrib.auth.models import User
from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse

from .models import Ticket


class CoreFunctionalityTests(TestCase):
    def setUp(self):
        cache.clear()
        self.alice = User.objects.create_user(username='alice', password='password123')
        self.bob = User.objects.create_user(username='bob', password='password123')
        self.alice_ticket = Ticket.objects.create(
            owner=self.alice,
            title='Alice Wi-Fi issue',
            description='Cannot connect to eduroam.',
            priority=Ticket.PRIORITY_HIGH,
        )
        self.bob_ticket = Ticket.objects.create(
            owner=self.bob,
            title='Bob confidential VPN token',
            description='Backup recovery code: SECRET-9941.',
            priority=Ticket.PRIORITY_HIGH,
        )

    def test_register_logout_login_flow(self):
        resp = self.client.post(
            reverse('register'),
            {
                'username': 'charlie',
                'password1': 'Str0ng!Pass#2026',
                'password2': 'Str0ng!Pass#2026',
            },
        )
        self.assertRedirects(resp, reverse('ticket_list'))
        self.assertTrue(User.objects.filter(username='charlie').exists())

        resp = self.client.post(reverse('logout'))
        self.assertRedirects(resp, reverse('login'))

        resp = self.client.post(
            reverse('login'),
            {'username': 'charlie', 'password': 'Str0ng!Pass#2026'},
        )
        self.assertRedirects(resp, reverse('ticket_list'))

    def test_ticket_crud_and_normal_search(self):
        self.client.login(username='alice', password='password123')

        # List shows own ticket and not Bob's
        resp = self.client.get(reverse('ticket_list'))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Alice Wi-Fi issue')
        self.assertNotContains(resp, 'Bob confidential VPN token')

        # Normal search matches own ticket
        resp = self.client.get(reverse('ticket_list'), {'q': 'Wi-Fi'})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Alice Wi-Fi issue')
        self.assertNotContains(resp, 'Bob confidential VPN token')

        # Create ticket
        resp = self.client.post(
            reverse('ticket_create'),
            {
                'title': 'New laptop request',
                'description': 'Need a replacement battery.',
                'priority': Ticket.PRIORITY_MEDIUM,
            },
        )
        new_ticket = Ticket.objects.get(title='New laptop request')
        self.assertEqual(new_ticket.owner, self.alice)
        self.assertRedirects(resp, reverse('ticket_detail', args=[new_ticket.pk]))

        # Detail view
        resp = self.client.get(reverse('ticket_detail', args=[new_ticket.pk]))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Need a replacement battery.')

        # Toggle status
        resp = self.client.post(reverse('ticket_toggle', args=[new_ticket.pk]))
        self.assertRedirects(resp, reverse('ticket_detail', args=[new_ticket.pk]))
        new_ticket.refresh_from_db()
        self.assertEqual(new_ticket.status, Ticket.STATUS_CLOSED)

        # Delete own ticket
        resp = self.client.post(reverse('ticket_delete', args=[new_ticket.pk]))
        self.assertRedirects(resp, reverse('ticket_list'))
        self.assertFalse(Ticket.objects.filter(pk=new_ticket.pk).exists())

    def test_seed_command_is_idempotent(self):
        User.objects.all().delete()
        Ticket.objects.all().delete()

        out = StringIO()
        call_command('seed', stdout=out)
        user_count_first = User.objects.count()
        ticket_count_first = Ticket.objects.count()

        call_command('seed', stdout=out)
        self.assertEqual(User.objects.count(), user_count_first)
        self.assertEqual(Ticket.objects.count(), ticket_count_first)
        self.assertEqual(user_count_first, 2)
        self.assertEqual(ticket_count_first, 6)


class DefaultVulnerabilityExploitTests(TestCase):
    """Verify all 5 OWASP Top 10 (2021) vulnerabilities are active by default."""

    def setUp(self):
        cache.clear()
        self.alice = User.objects.create_user(username='alice', password='password123')
        self.bob = User.objects.create_user(username='bob', password='password123')
        self.alice_ticket = Ticket.objects.create(
            owner=self.alice,
            title='Alice ticket',
            description='Alice description',
            priority=Ticket.PRIORITY_LOW,
        )
        self.bob_ticket = Ticket.objects.create(
            owner=self.bob,
            title='Bob secret ticket',
            description='Top secret Bob data',
            priority=Ticket.PRIORITY_HIGH,
        )

    def test_flaw_1_broken_access_control_idor(self):
        self.client.login(username='alice', password='password123')

        # Detail IDOR
        resp = self.client.get(reverse('ticket_detail', args=[self.bob_ticket.pk]))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Top secret Bob data')

        # Toggle IDOR
        resp = self.client.post(reverse('ticket_toggle', args=[self.bob_ticket.pk]))
        self.assertEqual(resp.status_code, 302)
        self.bob_ticket.refresh_from_db()
        self.assertEqual(self.bob_ticket.status, Ticket.STATUS_CLOSED)

        # Delete IDOR
        resp = self.client.post(reverse('ticket_delete', args=[self.bob_ticket.pk]))
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(Ticket.objects.filter(pk=self.bob_ticket.pk).exists())

    def test_flaw_2_cryptographic_failures_unsalted_md5(self):
        expected_digest = hashlib.md5(b'password123').hexdigest()
        expected_encoded = f'unsalted_md5$${expected_digest}'
        self.assertEqual(self.alice.password, expected_encoded)
        self.assertEqual(self.bob.password, expected_encoded)

    def test_flaw_3_sql_injection_leaks_all_tickets(self):
        self.client.login(username='alice', password='password123')
        resp = self.client.get(reverse('ticket_list'), {'q': "' OR 1=1 --"})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'Alice ticket')
        self.assertContains(resp, 'Bob secret ticket')

    def test_flaw_4_weak_password_and_no_login_rate_limit(self):
        # Weak password "123" accepted on registration
        resp = self.client.post(
            reverse('register'),
            {'username': 'weakuser', 'password1': '123', 'password2': '123'},
        )
        self.assertRedirects(resp, reverse('ticket_list'))
        self.assertTrue(User.objects.filter(username='weakuser').exists())
        self.client.logout()

        # No brute-force lockout after 6 failed login attempts
        for _ in range(6):
            resp = self.client.post(
                reverse('login'),
                {'username': 'alice', 'password': 'wrongpassword'},
            )
            self.assertEqual(resp.status_code, 200)

        # Still able to log in immediately
        resp = self.client.post(
            reverse('login'),
            {'username': 'alice', 'password': 'password123'},
        )
        self.assertRedirects(resp, reverse('ticket_list'))

    def test_flaw_5_security_logging_unconfigured(self):
        log_path = Path(settings.BASE_DIR) / 'security.log'
        if log_path.exists():
            os.remove(log_path)

        self.assertNotIn('tickets.security', getattr(settings, 'LOGGING', {}).get('loggers', {}))

        # Trigger failed login, unauthorized access, and ticket deletion
        self.client.post(reverse('login'), {'username': 'alice', 'password': 'bad'})
        self.client.login(username='alice', password='password123')
        self.client.get(reverse('ticket_detail', args=[self.bob_ticket.pk]))
        self.client.post(reverse('ticket_delete', args=[self.alice_ticket.pk]))

        self.assertFalse(log_path.exists())
