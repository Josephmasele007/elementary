from rest_framework import serializers
from .models import Device, TelemetryEvent

from .models import Geofence, DeviceConfig
from django.contrib.gis.geos import Point
from django.utils.dateparse import parse_datetime

from .models import User

class RegisterSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True)

    class Meta:
        model = User
        fields = ('username', 'password')  # Only username & password

    def create(self, validated_data):
        password = validated_data.pop('password')
        user = User.objects.create_user(password=password, **validated_data)
        return user


class DeviceSerializer(serializers.ModelSerializer):
    class Meta:
        model = Device
        fields = ('id','user','name','platform','manufacturer','model','os_version','last_seen','last_location','registered_at')
        read_only_fields = ('id','user','last_seen','last_location','registered_at')

class TelemetryEventSerializer(serializers.ModelSerializer):
    lat = serializers.FloatField(write_only=True, required=False)
    lon = serializers.FloatField(write_only=True, required=False)
    timestamp_utc = serializers.CharField()

    class Meta:
        model = TelemetryEvent
        fields = ('id','device','timestamp_utc','lat','lon','accuracy_m','note','location','received_at')
        read_only_fields = ('id','device','location','received_at')

    def validate_timestamp_utc(self, value):
        dt = parse_datetime(value)
        if not dt:
            raise serializers.ValidationError("Invalid timestamp_utc (ISO format expected)")
        return dt

    def create(self, validated_data):
        lat = validated_data.pop('lat', None)
        lon = validated_data.pop('lon', None)
        ts = validated_data.pop('timestamp_utc')
        device = validated_data.pop('device')
        location = None
        if lat is not None and lon is not None:
            location = Point(lon, lat, srid=4326)
        event = TelemetryEvent.objects.create(
            device=device,
            timestamp_utc=ts,
            location=location,
            **validated_data
        )
        # Update device last seen/location
        device.last_seen = event.timestamp_utc
        if location:
            device.last_location = location
        device.save(update_fields=['last_seen','last_location'])
        return event


# Geofence serializer
class GeofenceSerializer(serializers.ModelSerializer):
    class Meta:
        model = Geofence
        fields = ('id', 'name', 'owner', 'geometry', 'created_at', 'updated_at')
        read_only_fields = ('id', 'owner', 'created_at', 'updated_at')


# DeviceConfig serializer
class DeviceConfigSerializer(serializers.ModelSerializer):
    class Meta:
        model = DeviceConfig
        fields = ('id', 'device', 'config_json', 'updated_at')
        read_only_fields = ('id', 'device', 'updated_at')


# Bulk event upload serializer
class BulkTelemetryEventSerializer(serializers.Serializer):
    events = TelemetryEventSerializer(many=True)
