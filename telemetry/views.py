from rest_framework import viewsets, permissions, status
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.response import Response
from .models import Device, TelemetryEvent, Geofence, DeviceConfig
from .serializers import DeviceSerializer, TelemetryEventSerializer, GeofenceSerializer, DeviceConfigSerializer, BulkTelemetryEventSerializer
from django.shortcuts import get_object_or_404
from django.contrib.gis.measure import D
from django.contrib.gis.db.models.functions import Distance
from django.utils import timezone
from django.http import StreamingHttpResponse
from django.core.signing import TimestampSigner, BadSignature, SignatureExpired
import csv
from io import StringIO
from django.contrib.gis.geos import Point
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from django.shortcuts import get_object_or_404
from django.utils import timezone
from .models import Geofence, Device, DeviceConfig, TelemetryEvent
from .serializers import (
    GeofenceSerializer,
    DeviceConfigSerializer,
    BulkTelemetryEventSerializer,
    TelemetryEventSerializer,
)

signer = TimestampSigner()



from .serializers import RegisterSerializer
from .models import User

class RegisterView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            return Response({
                "message": "User created successfully",
                "user_id": user.id,
                "token": user.token,
                "token_expiration": user.token_expiration
            }, status=status.HTTP_201_CREATED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class LoginView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        username = request.data.get('username')
        password = request.data.get('password')
        if not username or not password:
            return Response({"error": "Username and password required"}, status=status.HTTP_400_BAD_REQUEST)

        try:
            user = User.objects.get(username=username)
        except User.DoesNotExist:
            return Response({"error": "Invalid credentials"}, status=status.HTTP_400_BAD_REQUEST)

        if not user.check_password(password):
            return Response({"error": "Invalid credentials"}, status=status.HTTP_400_BAD_REQUEST)

        # Refresh token on login
        user.refresh_token()
        return Response({
            "user_id": user.id,
            "token": user.token,
            "token_expiration": user.token_expiration
        })


class IsOwner(permissions.BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.user == request.user

class DeviceViewSet(viewsets.ModelViewSet):
    serializer_class = DeviceSerializer
    permission_classes = [permissions.IsAuthenticated, IsOwner]

    def get_queryset(self):
        return Device.objects.filter(user=self.request.user).order_by('-last_seen')

    def perform_create(self, serializer):
        serializer.save(user=self.request.user)

    @action(detail=True, methods=['post'])
    def send_share_link(self, request, pk=None):
        """
        Create a signed short-lived link for device details for sharing.
        Returns a signed token that UI can embed as ?token=<signed>
        """
        device = self.get_object()
        token = signer.sign(device.id)  # includes timestamp
        # optionally, we can set expiry handling on verification side
        share_url = f"{request.scheme}://{request.get_host()}/api/telemetry/shared/device/?token={token}"
        return Response({'share_url': share_url})


class SharedDeviceView(APIView):
    """View a device via a signed token link."""
    permission_classes = [permissions.AllowAny]  # public access

    def get(self, request):
        token = request.query_params.get('token')
        if not token:
            return Response({'error': 'token required'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            device_id = signer.unsign(token, max_age=60*60*24)  # 24 hours validity
        except SignatureExpired:
            return Response({'error': 'token expired'}, status=status.HTTP_410_GONE)
        except BadSignature:
            return Response({'error': 'invalid token'}, status=status.HTTP_400_BAD_REQUEST)

        device = get_object_or_404(Device, pk=device_id)
        serializer = DeviceSerializer(device)
        return Response(serializer.data)

class TelemetryEventViewSet(viewsets.ModelViewSet):
    serializer_class = TelemetryEventSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        # return events for devices the user owns
        return TelemetryEvent.objects.filter(device__user=self.request.user).order_by('-received_at')

    def create(self, request, *args, **kwargs):
        """
        Accept posted JSON with device_id or device token; create event.
        """
        data = request.data.copy()
        device_id = data.get('device_id')
        device = get_object_or_404(Device, id=device_id, user=request.user)
        data['device'] = device.id
        serializer = self.get_serializer(data=data)
        serializer.is_valid(raise_exception=True)
        serializer.save(device=device)
        return Response(serializer.data, status=status.HTTP_201_CREATED)

    @action(detail=False, methods=['get'])
    def nearest(self, request):
        """
        Find devices nearest to provided lat/lon within radius (meters).
        ?lat=..&lon=..&radius=1000
        """
        lat = request.query_params.get('lat')
        lon = request.query_params.get('lon')
        radius = float(request.query_params.get('radius', 1000))  # meters
        if not lat or not lon:
            return Response({'error':'lat & lon required'}, status=400)
        point = Point(float(lon), float(lat), srid=4326)
        qs = Device.objects.filter(last_location__distance_lte=(point, D(m=radius)))
        qs = qs.annotate(distance=Distance('last_location', point)).order_by('distance')
        out = [{'id':d.id, 'name':d.name, 'distance_m':d.distance.m, 'lat':d.last_location.y, 'lon':d.last_location.x} for d in qs]
        return Response(out)

    @action(detail=False, methods=['get'])
    def export_csv(self, request):
        """
        Stream CSV export for analysts. Filter params: device_id, from, to
        """
        device_id = request.query_params.get('device_id')
        qs = TelemetryEvent.objects.filter(device__user=request.user)
        if device_id:
            qs = qs.filter(device_id=device_id)
        from_ts = request.query_params.get('from')
        to_ts = request.query_params.get('to')
        if from_ts:
            qs = qs.filter(timestamp_utc__gte=from_ts)
        if to_ts:
            qs = qs.filter(timestamp_utc__lte=to_ts)
        qs = qs.order_by('timestamp_utc').select_related('device')

        def stream():
            pseudo = StringIO()
            writer = csv.writer(pseudo)
            writer.writerow(['device_id','device_name','timestamp_utc','lat','lon','accuracy_m','note','received_at'])
            yield pseudo.getvalue()
            pseudo.truncate(0); pseudo.seek(0)
            for e in qs.iterator():
                row = [
                    e.device_id, e.device.name, e.timestamp_utc.isoformat(),
                    e.location.y if e.location else '', e.location.x if e.location else '',
                    e.accuracy_m or '', e.note or '', e.received_at.isoformat()
                ]
                writer.writerow(row)
                yield pseudo.getvalue()
                pseudo.truncate(0); pseudo.seek(0)
        response = StreamingHttpResponse(stream(), content_type="text/csv")
        response['Content-Disposition'] = 'attachment; filename="telemetry_export.csv"'
        return response




class GeofenceListCreateView(APIView):
    """List or create geofences."""

    def get(self, request):
        geofences = Geofence.objects.filter(owner=request.user)
        serializer = GeofenceSerializer(geofences, many=True)
        return Response(serializer.data)

    def post(self, request):
        serializer = GeofenceSerializer(data=request.data)
        if serializer.is_valid():
            serializer.save(owner=request.user)
            return Response(serializer.data, status=status.HTTP_201_CREATED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class GeofenceDetailView(APIView):
    """Retrieve, update, or delete a geofence."""

    def get_object(self, pk, user):
        return get_object_or_404(Geofence, pk=pk, owner=user)

    def get(self, request, pk):
        geofence = self.get_object(pk, request.user)
        serializer = GeofenceSerializer(geofence)
        return Response(serializer.data)

    def put(self, request, pk):
        geofence = self.get_object(pk, request.user)
        serializer = GeofenceSerializer(geofence, data=request.data, partial=True)
        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

    def delete(self, request, pk):
        geofence = self.get_object(pk, request.user)
        geofence.delete()
        return Response({'message': 'Geofence deleted'}, status=status.HTTP_204_NO_CONTENT)



class DeviceConfigView(APIView):
    """Get or update device configuration."""

    def get_object(self, pk, user):
        device = get_object_or_404(Device, pk=pk, user=user)
        config, _ = DeviceConfig.objects.get_or_create(device=device)
        return config

    def get(self, request, pk):
        config = self.get_object(pk, request.user)
        serializer = DeviceConfigSerializer(config)
        return Response(serializer.data)

    def put(self, request, pk):
        config = self.get_object(pk, request.user)
        serializer = DeviceConfigSerializer(config, data=request.data, partial=True)
        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class BulkEventUploadView(APIView):
    """Bulk upload telemetry events."""

    def get(self, request):
        return Response({'message': 'Use POST to upload events in bulk'})

    def post(self, request):
        serializer = BulkTelemetryEventSerializer(data=request.data, many=True)
        if serializer.is_valid():
            events = serializer.save(user=request.user)
            out_serializer = TelemetryEventSerializer(events, many=True)
            return Response(out_serializer.data, status=status.HTTP_201_CREATED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)



class DeviceAnalyticsView(APIView):
    """Return analytics summary for a device."""

    def get(self, request, pk):
        device = get_object_or_404(Device, pk=pk, user=request.user)
        events = TelemetryEvent.objects.filter(device=device).order_by('timestamp_utc')
        event_count = events.count()
        movement_km = 0.0
        prev = None
        for e in events:
            if e.location and prev and prev.location:
                movement_km += prev.location.distance(e.location)
            prev = e
        return Response({'device': device.id, 'event_count': event_count, 'movement_km': movement_km})



class DeviceHealthView(APIView):
    """Return health metrics for a device."""

    def get(self, request, pk):
        device = get_object_or_404(Device, pk=pk, user=request.user)
        events = TelemetryEvent.objects.filter(device=device).order_by('-timestamp_utc')[:100]
        if not events:
            return Response({'device': device.id, 'status': 'No events recorded'})

        last_event = events[0]
        time_since_last = (timezone.now() - last_event.timestamp_utc).total_seconds() / 3600.0  # hours
        status_str = 'Healthy' if time_since_last < 1 else 'Warning' if time_since_last < 6 else 'Offline'

        return Response({
            'device': device.id,
            'last_event': last_event.timestamp_utc,
            'time_since_last_event_hours': time_since_last,
            'status': status_str,
            'event_count_last_24h': TelemetryEvent.objects.filter(
                device=device, timestamp_utc__gte=timezone.now()-timezone.timedelta(hours=24)
            ).count()
        })



class DeviceLocationHistoryView(APIView):
    """Return location history for a device."""

    def get(self, request, pk):
        device = get_object_or_404(Device, pk=pk, user=request.user)
        events = TelemetryEvent.objects.filter(device=device).order_by('timestamp_utc')
        history = [{
            'timestamp_utc': e.timestamp_utc,
            'lat': e.location.y if e.location else None,
            'lon': e.location.x if e.location else None,
            'accuracy_m': e.accuracy_m
        } for e in events if e.location]
        return Response({'device': device.id, 'location_history': history})
