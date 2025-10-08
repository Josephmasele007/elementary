telemetry_platform/
├─ docker-compose.yml
├─ Dockerfile
├─ requirements.txt
├─ manage.py
├─ telemetry_platform/
│  ├─ settings.py
│  ├─ urls.py
│  └─ celery.py
└─ telemetry/
   ├─ models.py
   ├─ serializers.py
   ├─ views.py
   ├─ tasks.py
   ├─ urls.py
   ├─ admin.py
   └─ utils.py



1. Run Celery & Beat (In separate terminals)
celery -A telemetry_platform worker -l info
celery -A telemetry_platform beat -l info

2. Know postgress version
psql --version

3.  Install the PostGIS extension for PostgreSQL 16 (This covers everything you need for Django + PostGIS + GDAL support.)
sudo apt update
sudo apt install -y postgis postgresql-16-postgis-3 gdal-bin libgdal-dev libgeos-dev


4. Enter PostgreSQL shell:
sudo -u postgres psql

5. Connect to your database (replace telemetry if your DB name differs):
\c telemetry;

6. Create the PostGIS extension:
CREATE EXTENSION IF NOT EXISTS postgis;

7.  Exit:
\q

8. Run Django migrations:
python manage.py makemigrations
python manage.py migrate

9. Verify PostGIS is active
sudo -u postgres psql -d telemetry -c "SELECT PostGIS_Full_Version();"


###  Note
Starting with Django 5.2, OSMGeoAdmin was deprecated and then fully removed because 
the old OpenStreetMap widget was replaced with the new LeafletGeoAdmin from django.contrib.gis.admin or 
the external library django-leaflet.

🩵 Fix  (Recommended): Use LeafletGeoAdmin

10. Run the collect command (To collect leafstyles)
python manage.py collectstatic


11. If you want to drop table without interfers PostGIS extension
DO $$
DECLARE 
    tbl text;
BEGIN
    FOR tbl IN 
        SELECT tablename
        FROM pg_tables
        WHERE schemaname = 'public'
        AND tablename NOT IN ('spatial_ref_sys', 'geometry_columns', 'geography_columns', 'raster_columns', 'raster_overviews')
    LOOP
        EXECUTE 'DROP TABLE IF EXISTS ' || quote_ident(tbl) || ' CASCADE';
    END LOOP;
END $$;
