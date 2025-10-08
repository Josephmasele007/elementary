from rest_framework.routers import DefaultRouter
from .views import DeviceViewSet, TelemetryEventViewSet
from django.urls import path, include
from .views import (
    GeofenceListCreateView, SharedDeviceView,
    GeofenceDetailView,RegisterView, LoginView,
    DeviceConfigView,
    BulkEventUploadView,
    DeviceAnalyticsView,
    DeviceHealthView,
    DeviceLocationHistoryView,
)
from . import views



router = DefaultRouter()
router.register(r'devices', DeviceViewSet, basename='devices')
router.register(r'events', TelemetryEventViewSet, basename='events')


urlpatterns = [
    path('', include(router.urls)),
    path('devices/shared/', SharedDeviceView.as_view(), name='shared-device'),
    path('register/', RegisterView.as_view(), name='register'),
    path('login/', LoginView.as_view(), name='login'),
    path('geofences/', GeofenceListCreateView.as_view(), name='geofence-list-create'),
    path('geofences/<int:pk>/', GeofenceDetailView.as_view(), name='geofence-detail'),
    path('devices/<int:pk>/config/', DeviceConfigView.as_view(), name='device-config'),
    path('telemetry/bulk-upload/', BulkEventUploadView.as_view(), name='bulk-event-upload'),
    path('devices/<int:pk>/analytics/', DeviceAnalyticsView.as_view(), name='device-analytics'),
    path('devices/<int:pk>/health/', DeviceHealthView.as_view(), name='device-health'),
    path('devices/<int:pk>/location-history/', DeviceLocationHistoryView.as_view(), name='device-location-history'),
    
    path("wallet-to-account/", views.tigo_wallet_to_account, name="tigo_wallet_to_account"),
    path("account-to-wallet/", views.tigo_account_to_wallet, name="tigo_account_to_wallet"),
]



