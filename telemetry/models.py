from django.contrib.gis.db import models as geomodels
from django.db import models
from django.conf import settings
from django.utils import timezone
from django.contrib.postgres.indexes import BrinIndex
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin
from django.utils import timezone
import secrets
from datetime import timedelta

class UserManager(BaseUserManager):
    def create_user(self, username, password=None, **extra_fields):
        if not username:
            raise ValueError('Username is required')
        user = self.model(username=username, **extra_fields)
        user.set_password(password)
        # Set token and expiration automatically (default 24 hours)
        user.token = secrets.token_urlsafe(16)
        user.token_expiration = timezone.now() + timedelta(hours=24)
        user.save(using=self._db)
        return user

    def create_superuser(self, username, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        if not password:
            raise ValueError('Superusers must have a password')
        return self.create_user(username, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin):
    username = models.CharField(max_length=150, unique=True)
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    token = models.CharField(max_length=255, blank=True)
    token_expiration = models.DateTimeField(null=True, blank=True)
    token_expiration_hours = models.PositiveIntegerField(default=24)

    objects = UserManager()

    USERNAME_FIELD = 'username'
    REQUIRED_FIELDS = []

    def __str__(self):
        return self.username

    def refresh_token(self):
        """Generate a new token and set expiration"""
        self.token = secrets.token_urlsafe(32)
        self.token_expiration = timezone.now() + timedelta(hours=self.token_expiration_hours)
        self.save(update_fields=['token', 'token_expiration'])


class Device(geomodels.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='devices')
    name = models.CharField(max_length=200)
    platform = models.CharField(max_length=50)
    manufacturer = models.CharField(max_length=200, blank=True, null=True)
    model = models.CharField(max_length=200, blank=True, null=True)
    os_version = models.CharField(max_length=50, blank=True, null=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    last_location = geomodels.PointField(srid=4326, null=True, blank=True, geography=True)
    registered_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=['user', 'name']),
        ]

    def __str__(self):
        return f"{self.name} ({self.platform})"


class TelemetryEvent(geomodels.Model):
    device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name='events', db_index=True)
    timestamp_utc = models.DateTimeField()
    location = geomodels.PointField(srid=4326, null=True, blank=True, geography=True)
    accuracy_m = models.FloatField(null=True, blank=True)
    note = models.TextField(blank=True, null=True)
    received_at = models.DateTimeField(default=timezone.now, db_index=True)

    class Meta:
        indexes = [
            models.Index(fields=['-received_at']),
            BrinIndex(fields=['timestamp_utc']),
        ]

    def __str__(self):
        return f"{self.device.name} @ {self.timestamp_utc.isoformat()}"


class Geofence(geomodels.Model):
    name = models.CharField(max_length=200)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='geofences')
    geometry = geomodels.PolygonField(srid=4326)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name


class DeviceConfig(models.Model):
    device = models.OneToOneField(Device, on_delete=models.CASCADE, related_name='config')
    config_json = models.JSONField(default=dict, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Config for {self.device.name}"





import uuid

class TigoTransaction(models.Model):
    TRANSACTION_TYPES = [
        ('W2A', 'Wallet to Account'),
        ('A2W', 'Account to Wallet'),
    ]

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    txn_type = models.CharField(max_length=3, choices=TRANSACTION_TYPES)
    txn_id = models.CharField(max_length=50, blank=True, null=True)
    reference_id = models.CharField(max_length=100, blank=True, null=True)
    msisdn = models.CharField(max_length=15)
    msisdn1 = models.CharField(max_length=15, blank=True, null=True)
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    sender_name = models.CharField(max_length=100, blank=True, null=True)
    brand_id = models.CharField(max_length=20, blank=True, null=True)
    result_code = models.CharField(max_length=20, blank=True, null=True)
    result_desc = models.TextField(blank=True, null=True)
    status = models.CharField(max_length=20, default='PENDING')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.txn_type} | {self.txn_id or self.reference_id} | {self.status}"
