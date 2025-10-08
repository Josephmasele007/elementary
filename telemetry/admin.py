from django.contrib import admin
from django.utils import timezone
from django.db.models import Count
from leaflet.admin import LeafletGeoAdmin
from .models import Device, TelemetryEvent, Geofence, DeviceConfig, User

# -----------------------------
# Device Admin
# -----------------------------
@admin.register(Device)
class DeviceAdmin(LeafletGeoAdmin):
    list_display = ('name', 'user', 'platform', 'last_seen', 'event_count_last_24h', 'status_colored')
    search_fields = ('name', 'user__username', 'platform')
    readonly_fields = ('last_location', 'registered_at')
    change_list_template = 'admin/device_changelist.html'

    def event_count_last_24h(self, obj):
        count = TelemetryEvent.objects.filter(
            device=obj, timestamp_utc__gte=timezone.now()-timezone.timedelta(hours=24)
        ).count()
        return count
    event_count_last_24h.short_description = "Events (last 24h)"

    def status_colored(self, obj):
        if not obj.last_seen:
            color = 'gray'
            status = 'No events'
        else:
            hours_since = (timezone.now() - obj.last_seen).total_seconds() / 3600
            if hours_since < 1:
                color = 'green'
                status = 'Healthy'
            elif hours_since < 6:
                color = 'orange'
                status = 'Warning'
            else:
                color = 'red'
                status = 'Offline'
        return f'<span style="color:{color}; font-weight:bold">{status}</span>'
    status_colored.allow_tags = True
    status_colored.short_description = "Status"

    def changelist_view(self, request, extra_context=None):
        extra_context = extra_context or {}
        devices = Device.objects.all()
        labels = [d.name for d in devices]
        event_counts = [TelemetryEvent.objects.filter(device=d).count() for d in devices]
        extra_context['device_labels'] = labels
        extra_context['device_counts'] = event_counts

        movement_data = []
        for d in devices:
            events = TelemetryEvent.objects.filter(device=d).order_by('timestamp_utc')
            km = 0
            prev = None
            for e in events:
                if e.location and prev and prev.location:
                    km += prev.location.distance(e.location)
                prev = e
            movement_data.append(round(km, 2))
        extra_context['movement_data'] = movement_data

        # Map: last device locations
        extra_context['device_map_points'] = [
            {'name': d.name, 'lat': d.last_location.y, 'lon': d.last_location.x} 
            for d in devices if d.last_location
        ]
        return super().changelist_view(request, extra_context=extra_context)

# -----------------------------
# User Admin
# -----------------------------
@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    list_display = ('username','is_staff','is_superuser','token','token_expiration')
    readonly_fields = ('token', 'token_expiration')

# -----------------------------
# TelemetryEvent Admin
# -----------------------------
@admin.register(TelemetryEvent)
class TelemetryEventAdmin(LeafletGeoAdmin):
    list_display = ('device','timestamp_utc','lat','lon','accuracy_m','received_at')
    readonly_fields = ('location','received_at')

    def lat(self,obj):
        return obj.location.y if obj.location else None
    def lon(self,obj):
        return obj.location.x if obj.location else None

    change_list_template = 'admin/telemetry_changelist.html'

# -----------------------------
# Geofence Admin
# -----------------------------
@admin.register(Geofence)
class GeofenceAdmin(LeafletGeoAdmin):
    list_display = ('name','owner','created_at','updated_at')
    readonly_fields = ('created_at','updated_at')

# -----------------------------
# DeviceConfig Admin
# -----------------------------
@admin.register(DeviceConfig)
class DeviceConfigAdmin(admin.ModelAdmin):
    list_display = ('device','updated_at')
    readonly_fields = ('updated_at',)





from .models import TigoTransaction

@admin.register(TigoTransaction)
class TigoTransactionAdmin(admin.ModelAdmin):
    list_display = (
        'id', 'txn_type', 'txn_id', 'reference_id', 'msisdn', 'amount',
        'status', 'result_code', 'created_at', 'updated_at'
    )
    list_filter = (
        'txn_type', 'status', 'result_code', 'created_at'
    )
    search_fields = (
        'txn_id', 'reference_id', 'msisdn', 'sender_name', 'brand_id'
    )
    readonly_fields = (
        'id', 'created_at', 'updated_at'
    )
    ordering = ('-created_at',)
    date_hierarchy = 'created_at'
    list_per_page = 25
