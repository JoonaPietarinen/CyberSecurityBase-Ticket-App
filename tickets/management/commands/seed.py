from django.contrib.auth.models import User
from django.core.management.base import BaseCommand

from tickets.models import Ticket


class Command(BaseCommand):
    help = 'Idempotently seed test users (alice, bob) and sample support tickets.'

    def handle(self, *args, **options):
        seed_users = [
            ('alice', 'password123'),
            ('bob', 'password123'),
        ]

        users = {}
        for username, password in seed_users:
            user, created = User.objects.get_or_create(username=username)
            if created:
                user.set_password(password)
                user.save()
                self.stdout.write(self.style.SUCCESS(f'Created user: {username}'))
            else:
                self.stdout.write(f'User already exists: {username}')
            users[username] = user

        seed_tickets = [
            (
                'alice',
                'Cannot connect to campus Wi-Fi',
                'Eduroam does not accept my credentials',
                Ticket.PRIORITY_HIGH,
                Ticket.STATUS_OPEN,
            ),
            (
                'alice',
                'Request access to GitLab group',
                'Please add my account to the project GitLab group.',
                Ticket.PRIORITY_MEDIUM,
                Ticket.STATUS_OPEN,
            ),
            (
                'alice',
                'Printer jam on 3rd floor',
                'Paper jam cleared yesterday; keeping ticket for records.',
                Ticket.PRIORITY_LOW,
                Ticket.STATUS_CLOSED,
            ),
            (
                'bob',
                'Confidential: VPN token reset',
                'Lost hardware MFA token. Backup recovery code: BOB-RECOVERY-0000.',
                Ticket.PRIORITY_HIGH,
                Ticket.STATUS_OPEN,
            ),
            (
                'bob',
                'Payroll bank account update',
                'Please update my direct deposit IBAN to FI21 1234 5678 9999 99.',
                Ticket.PRIORITY_HIGH,
                Ticket.STATUS_OPEN,
            ),
            (
                'bob',
                'Monitor flickering at workstation 14',
                'DisplayPort cable may need replacement.',
                Ticket.PRIORITY_LOW,
                Ticket.STATUS_CLOSED,
            ),
        ]

        created_count = 0
        for owner_name, title, description, priority, status in seed_tickets:
            _, created = Ticket.objects.get_or_create(
                owner=users[owner_name],
                title=title,
                defaults={
                    'description': description,
                    'priority': priority,
                    'status': status,
                },
            )
            if created:
                created_count += 1

        self.stdout.write(
            self.style.SUCCESS(
                f'Seeding complete ({created_count} new ticket(s) created; '
                f'{Ticket.objects.count()} total in database).'
            )
        )
