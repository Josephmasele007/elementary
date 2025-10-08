from django.urls import path
from . import views

urlpatterns = [
    path('', views.home_view, name='home'),
    path('register/', views.register_view, name='register'),
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('devices/', views.devices_view, name='devices'),
    path('devices/<int:device_id>/', views.device_detail_view, name='device-detail'),
    path('events/', views.events_view, name='events'),
    path('geofences/', views.geofences_view, name='geofences'),
    path('analytics/<int:device_id>/', views.analytics_view, name='analytics'),
    path('device/<int:device_id>/config/', views.device_config_view, name='device-config'),
    path('external/geocode/', views.geocode_view, name='geocode'),
    path('external/weather/', views.weather_view, name='weather'),
    path('external/poi/', views.poi_view, name='poi'),
]
