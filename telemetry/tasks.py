from celery import shared_task
from django.utils import timezone
from .models import TelemetryEvent, Device
from django.contrib.gis.measure import D
from django.contrib.gis.geos import Point
from django.db.models import Count
from datetime import timedelta
from django.core.mail import send_mail
from django.conf import settings

@shared_task
def daily_device_summary():
    """
    Summarize activity per device for previous day (count events, distance travelled estimate).
    Store results or send to analysts via email / push.
    """
    to_time = timezone.now()
    from_time = to_time - timedelta(days=1)
    devices = Device.objects.all()
    summaries = []
    for d in devices:
        events = TelemetryEvent.objects.filter(device=d, timestamp_utc__range=(from_time, to_time)).order_by('timestamp_utc')
        count = events.count()
        # crude distance estimate: sum distances between consecutive points
        last_point = None
        dist_m = 0.0
        prev = None
        for e in events:
            if e.location and prev:
                dist_m += prev.location.distance(e.location) * 1000  # distance returns degrees? geography gives meters in PostGIS
            prev = e
        summaries.append((d.id, d.name, count, dist_m))
    # Example: write to a DB table or send email
    # send simple email (configure EMAIL_* in settings)
    text = "\n".join([f"{s[1]}: events={s[2]}, approx_moved={s[3]:.2f}" for s in summaries])
    send_mail("Daily Device Summary", text, settings.DEFAULT_FROM_EMAIL, [settings.ADMIN_EMAIL])

@shared_task
def alert_geofence_breach(geofence_wkt, since_minutes=30):
    """
    Example: check for devices entering a WKT geofence in last N minutes and notify owner.
    geofence_wkt: polygon WKT string
    """
    from django.contrib.gis.geos import GEOSGeometry
    geom = GEOSGeometry(geofence_wkt, srid=4326)
    since = timezone.now() - timedelta(minutes=since_minutes)
    events = TelemetryEvent.objects.filter(timestamp_utc__gte=since, location__within=geom).select_related('device')
    # Group by device
    device_ids = set(e.device_id for e in events)
    for did in device_ids:
        device = Device.objects.get(id=did)
        # notify device.user, via email or push (example: email)
        send_mail("Geofence alert", f"Device {device.name} entered geofence", settings.DEFAULT_FROM_EMAIL, [device.user.email])
