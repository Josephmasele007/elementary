from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.urls import reverse
import requests
from django.conf import settings


# User registeration
def register_view(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        password1 = request.POST.get('password1')
        password2 = request.POST.get('password2')

        # Check if passwords match
        if password1 != password2:
            messages.error(request, "Passwords do not match.")
            return render(request, 'register.html', {
                'username': username
            })

        # Prepare payload
        payload = {
            'username': username,
            'password': password1
        }

        # Call your API
        resp = requests.post(f'{settings.API_BASE_URL}/api/telemetry/register/', json=payload)

        if resp.status_code == 201:
            messages.success(request, 'Registration successful. Please log in.')
            return redirect(reverse('login'))
        else:
            try:
                error_msg = resp.json().get('detail', 'Registration failed. Try a different username.')
            except:
                error_msg = 'Registration failed. Try a different username.'
            messages.error(request, error_msg)

        # Pre-fill username after failed attempt
        return render(request, 'register.html', {
            'username': username
        })

    # GET request
    return render(request, 'register.html')


# User login
def login_view(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        
        resp = requests.post(
            f'{settings.API_BASE_URL}/api/telemetry/login/', 
            json={'username': username, 'password': password}
        )
        
        if resp.status_code == 200:
            data = resp.json()
            request.session['auth_token'] = data.get('token')
            request.session['username'] = username
            return redirect(reverse('home'))
        else:
            # Show error message using Django messages framework
            messages.error(request, 'Invalid credentials. Please try again')
    return render(request, 'login.html')

# logout
def logout_view(request):
    request.session.flush()
    messages.info(request, 'Logged out successfully.')
    return redirect(reverse('login'))

# Device list and detail
@login_required
def devices_view(request):
    token = request.session.get('auth_token')
    if not token:
        messages.error(request, 'Session expired. Please log in again.')
        return redirect('login')
    resp = requests.get(f'{settings.API_BASE_URL}/api/telemetry/devices/', headers={'Authorization': f'Token {token}'})
    devices = resp.json() if resp.status_code == 200 else []
    # Add more details: count, platforms, last seen summary
    device_count = len(devices)
    platforms = set(d['platform'] for d in devices)
    last_seen = max([d['last_seen'] for d in devices if d['last_seen']], default=None)
    return render(request, 'devices.html', {
        'devices': devices,
        'device_count': device_count,
        'platforms': platforms,
        'last_seen': last_seen,
    })

@login_required
def device_detail_view(request, device_id):
    resp = requests.get(f'{settings.API_BASE_URL}/api/telemetry/devices/{device_id}/', headers={'Authorization': f'Token {request.user.auth_token}'})
    device = resp.json() if resp.status_code == 200 else None
    return render(request, 'device_detail.html', {'device': device})

# Telemetry events
@login_required
def events_view(request):
    token = request.session.get('auth_token')
    if not token:
        messages.error(request, 'Session expired. Please log in again.')
        return redirect('login')
    resp = requests.get(f'{settings.API_BASE_URL}/api/telemetry/events/', headers={'Authorization': f'Token {token}'})
    events = resp.json() if resp.status_code == 200 else []
    event_count = len(events)
    return render(request, 'events.html', {
        'events': events,
        'event_count': event_count,
    })

# Geofences
@login_required
def geofences_view(request):
    token = request.session.get('auth_token')
    if not token:
        messages.error(request, 'Session expired. Please log in again.')
        return redirect('login')
    resp = requests.get(f'{settings.API_BASE_URL}/api/telemetry/geofences/', headers={'Authorization': f'Token {token}'})
    geofences = resp.json() if resp.status_code == 200 else []
    geofence_count = len(geofences)
    return render(request, 'geofences.html', {
        'geofences': geofences,
        'geofence_count': geofence_count,
    })

# Analytics
@login_required
def analytics_view(request, device_id):
    resp = requests.get(f'{settings.API_BASE_URL}/api/telemetry/device/{device_id}/analytics/', headers={'Authorization': f'Token {request.user.auth_token}'})
    analytics = resp.json() if resp.status_code == 200 else {}
    return render(request, 'analytics.html', {'analytics': analytics})

# Device config
@login_required
def device_config_view(request, device_id):
    resp = requests.get(f'{settings.API_BASE_URL}/api/telemetry/device/{device_id}/config/', headers={'Authorization': f'Token {request.user.auth_token}'})
    config = resp.json() if resp.status_code == 200 else {}
    return render(request, 'device_config.html', {'config': config, 'device_id': device_id})

# External APIs
@login_required
def geocode_view(request):
    result = None
    if request.method == 'POST':
        address = request.POST.get('address')
        resp = requests.post(f'{settings.API_BASE_URL}/api/telemetry/external/geocode/', json={'address': address})
        if resp.status_code == 200:
            result = resp.json()
        else:
            messages.error(request, 'No result found')
    return render(request, 'geocode.html', {'result': result})

@login_required
def weather_view(request):
    result = None
    if request.method == 'POST':
        lat = request.POST.get('lat')
        lon = request.POST.get('lon')
        resp = requests.post(f'{settings.API_BASE_URL}/api/telemetry/external/weather/', json={'lat': lat, 'lon': lon})
        if resp.status_code == 200:
            result = resp.json()
        else:
            messages.error(request, 'No weather data')
    return render(request, 'weather.html', {'result': result})

@login_required
def poi_view(request):
    results = None
    if request.method == 'POST':
        lat = request.POST.get('lat')
        lon = request.POST.get('lon')
        query = request.POST.get('query', '')
        resp = requests.post(f'{settings.API_BASE_URL}/api/telemetry/external/poi/', json={'lat': lat, 'lon': lon, 'query': query})
        if resp.status_code == 200:
            results = resp.json()
        else:
            messages.error(request, 'No POI found')
    return render(request, 'poi.html', {'results': results})

# Home/dashboard
@login_required
def home_view(request):
    return render(request, 'home.html')

