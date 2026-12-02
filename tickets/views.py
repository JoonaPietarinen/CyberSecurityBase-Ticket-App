import logging

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import UserCreationForm
from django.core.cache import cache
from django.db import connection
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.dateparse import parse_datetime
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from .forms import TicketForm
from .models import Ticket

security_logger = logging.getLogger('tickets.security')

MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 300  # 5 minutes


def get_client_ip(request):
    forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if forwarded_for:
        return forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', 'unknown')


def home(request):
    if request.user.is_authenticated:
        return redirect('ticket_list')
    return redirect('login')


def register_view(request):
    if request.user.is_authenticated:
        return redirect('ticket_list')

    if request.method == 'POST':
        form = UserCreationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, f'Welcome, {user.username}! Your account has been created.')
            return redirect('ticket_list')
    else:
        form = UserCreationForm()

    return render(request, 'tickets/register.html', {'form': form})


def login_view(request):
    if request.user.is_authenticated:
        return redirect('ticket_list')

    error = None
    username = ''

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')

        # FLAW 4 (A07:2021 - Identification and Authentication Failures):
        # No brute-force protection or rate limiting on the login view.
        # FIX 4 (A07:2021 - Identification and Authentication Failures):
        # Block login attempts for 5 minutes after 5 failed attempts per username/IP (HTTP 429).
        #cache_key = f'login_attempts:{get_client_ip(request)}:{username.lower()}'
        #attempts = cache.get(cache_key, 0)
        #if attempts >= MAX_LOGIN_ATTEMPTS:
        #    return render(
        #        request,
        #        'tickets/login.html',
        #        {
        #            'error': 'Too many failed login attempts. Please try again in 5 minutes.',
        #            'username': username,
        #        },
        #        status=429,
        #    )

        user = authenticate(request, username=username, password=password)
        if user is not None:
            # FIX 4 (A07:2021 - Identification and Authentication Failures):
            # Clear failed attempt counter after a successful login.
            #cache.delete(cache_key)

            login(request, user)
            next_url = request.POST.get('next') or request.GET.get('next')
            if next_url and url_has_allowed_host_and_scheme(
                next_url, allowed_hosts={request.get_host()}
            ):
                return redirect(next_url)
            return redirect('ticket_list')

        # FLAW 5 (A09:2021 - Security Logging and Monitoring Failures):
        # Failed login attempts are not logged.
        # FIX 5 (A09:2021 - Security Logging and Monitoring Failures):
        # Log failed login attempts with client IP, username, and target resource (never passwords).
        #security_logger.warning(
        #    'Failed login attempt | ip=%s user=%s resource=%s',
        #    get_client_ip(request),
        #    username or '<empty>',
        #    request.path,
        #)

        # FLAW 4 (A07:2021 - Identification and Authentication Failures):
        # Failed login attempts are not counted or throttled.
        # FIX 4 (A07:2021 - Identification and Authentication Failures):
        # Record failed attempts in cache and return HTTP 429 once the threshold is reached.
        #attempts += 1
        #cache.set(cache_key, attempts, timeout=LOGIN_LOCKOUT_SECONDS)
        #if attempts >= MAX_LOGIN_ATTEMPTS:
        #    return render(
        #        request,
        #        'tickets/login.html',
        #        {
        #            'error': 'Too many failed login attempts. Please try again in 5 minutes.',
        #            'username': username,
        #        },
        #        status=429,
        #    )

        error = 'Invalid username or password.'

    return render(
        request,
        'tickets/login.html',
        {
            'error': error,
            'username': username,
            'next': request.GET.get('next', ''),
        },
    )


@require_POST
def logout_view(request):
    logout(request)
    messages.info(request, 'You have been logged out.')
    return redirect('login')


@login_required
def ticket_list(request):
    q = request.GET.get('q', '').strip()

    if q:
        # FLAW 3 (A03:2021 - Injection):
        # Raw SQL query interpolates user input `q` directly via an f-string.
        # Entering `' OR 1=1 --` leaks all users' tickets.
        # --- FLAW 3: COMMENT OUT THIS BLOCK TO FIX ---
        with connection.cursor() as cursor:
            sql = (
                f"SELECT id, owner_id, title, description, priority, status, created_at "
                f"FROM tickets_ticket "
                f"WHERE owner_id = {request.user.id} AND title LIKE '%{q}%'"
            )
            cursor.execute(sql)
            rows = cursor.fetchall()
        tickets = [
            Ticket(
                id=row[0],
                owner_id=row[1],
                title=row[2],
                description=row[3],
                priority=row[4],
                status=row[5],
                created_at=parse_datetime(row[6]) if isinstance(row[6], str) else row[6],
            )
            for row in rows
        ]
        # --- END FLAW 3 ---
        # FIX 3 (A03:2021 - Injection):
        # Replace raw SQL with a parameterized Django ORM query.
        #tickets = Ticket.objects.filter(owner=request.user, title__icontains=q)
    else:
        tickets = Ticket.objects.filter(owner=request.user)

    return render(
        request,
        'tickets/ticket_list.html',
        {
            'tickets': tickets,
            'q': q,
        },
    )


@login_required
def ticket_create(request):
    if request.method == 'POST':
        form = TicketForm(request.POST)
        if form.is_valid():
            ticket = form.save(commit=False)
            ticket.owner = request.user
            ticket.save()
            messages.success(request, f'Ticket #{ticket.pk} created.')
            return redirect('ticket_detail', pk=ticket.pk)
    else:
        form = TicketForm()

    return render(request, 'tickets/ticket_form.html', {'form': form})


@login_required
def ticket_detail(request, pk):
    # FLAW 1 (A01:2021 - Broken Access Control):
    # Fetches the ticket solely by primary key without checking ownership (IDOR).
    ticket = get_object_or_404(Ticket, pk=pk)

    # FLAW 5 (A09:2021 - Security Logging and Monitoring Failures):
    # Unauthorized ticket access attempts are not logged.
    # FIX 5 (A09:2021 - Security Logging and Monitoring Failures):
    # Log unauthorized ticket access attempts with client IP, username, and target resource.
    #if ticket.owner != request.user:
    #    security_logger.warning(
    #        'Unauthorized ticket access attempt | ip=%s user=%s resource=%s',
    #        get_client_ip(request),
    #        request.user.username,
    #        request.path,
    #    )

    # FIX 1 (A01:2021 - Broken Access Control):
    # Reject access with 403 Forbidden if the authenticated user does not own the ticket.
    #if ticket.owner != request.user:
    #    return HttpResponseForbidden('You do not have permission to view this ticket.')

    return render(request, 'tickets/ticket_detail.html', {'ticket': ticket})


@login_required
@require_POST
def ticket_toggle(request, pk):
    # FLAW 1 (A01:2021 - Broken Access Control):
    # Fetches the ticket solely by primary key without checking ownership (IDOR).
    ticket = get_object_or_404(Ticket, pk=pk)

    # FLAW 5 (A09:2021 - Security Logging and Monitoring Failures):
    # Unauthorized ticket modification attempts are not logged.
    # FIX 5 (A09:2021 - Security Logging and Monitoring Failures):
    # Log unauthorized ticket access attempts with client IP, username, and target resource.
    #if ticket.owner != request.user:
    #    security_logger.warning(
    #        'Unauthorized ticket access attempt | ip=%s user=%s resource=%s',
    #        get_client_ip(request),
    #        request.user.username,
    #        request.path,
    #    )

    # FIX 1 (A01:2021 - Broken Access Control):
    # Reject status toggle with 403 Forbidden if the authenticated user does not own the ticket.
    #if ticket.owner != request.user:
    #    return HttpResponseForbidden('You do not have permission to modify this ticket.')

    if ticket.status == Ticket.STATUS_OPEN:
        ticket.status = Ticket.STATUS_CLOSED
    else:
        ticket.status = Ticket.STATUS_OPEN
    ticket.save(update_fields=['status'])
    messages.success(request, f'Ticket #{ticket.pk} marked as {ticket.get_status_display()}.')

    next_url = request.POST.get('next')
    if next_url and url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        return redirect(next_url)
    return redirect('ticket_detail', pk=ticket.pk)


@login_required
def ticket_delete(request, pk):
    # FLAW 1 (A01:2021 - Broken Access Control):
    # Fetches the ticket solely by primary key without checking ownership (IDOR).
    ticket = get_object_or_404(Ticket, pk=pk)

    # FLAW 5 (A09:2021 - Security Logging and Monitoring Failures):
    # Unauthorized ticket deletion attempts are not logged.
    # FIX 5 (A09:2021 - Security Logging and Monitoring Failures):
    # Log unauthorized ticket access attempts with client IP, username, and target resource.
    #if ticket.owner != request.user:
    #    security_logger.warning(
    #        'Unauthorized ticket access attempt | ip=%s user=%s resource=%s',
    #        get_client_ip(request),
    #        request.user.username,
    #        request.path,
    #    )

    # FIX 1 (A01:2021 - Broken Access Control):
    # Reject deletion with 403 Forbidden if the authenticated user does not own the ticket.
    #if ticket.owner != request.user:
    #    return HttpResponseForbidden('You do not have permission to delete this ticket.')

    if request.method == 'POST':
        # FLAW 5 (A09:2021 - Security Logging and Monitoring Failures):
        # Ticket deletions are not logged.
        # FIX 5 (A09:2021 - Security Logging and Monitoring Failures):
        # Log ticket deletion with client IP, username, and target resource.
        #security_logger.info(
        #    'Ticket deleted | ip=%s user=%s resource=%s',
        #    get_client_ip(request),
        #    request.user.username,
        #    request.path,
        #)

        ticket.delete()
        messages.success(request, f'Ticket #{pk} has been deleted.')
        return redirect('ticket_list')

    return render(request, 'tickets/ticket_confirm_delete.html', {'ticket': ticket})
