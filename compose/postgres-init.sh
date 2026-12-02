#!/bin/sh
# Creates schema-scoped non-superuser owner and runtime app/writer roles for all
# stateful Plat5 services (control_plane, identity, audit). Postgres runs this
# once, on an empty data directory.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v cp_owner_password="$CONTROL_PLANE_OWNER_PASSWORD" \
  -v cp_app_password="$CONTROL_PLANE_APP_PASSWORD" \
  -v id_owner_password="$IDENTITY_OWNER_PASSWORD" \
  -v id_app_password="$IDENTITY_APP_PASSWORD" \
  -v audit_owner_password="$AUDIT_OWNER_PASSWORD" \
  -v audit_writer_password="$AUDIT_WRITER_PASSWORD" <<'SQL'
CREATE ROLE control_plane_owner LOGIN PASSWORD :'cp_owner_password';
CREATE ROLE control_plane_app LOGIN PASSWORD :'cp_app_password';
CREATE SCHEMA control_plane AUTHORIZATION control_plane_owner;

CREATE ROLE identity_owner LOGIN PASSWORD :'id_owner_password';
CREATE ROLE identity_app LOGIN PASSWORD :'id_app_password';
CREATE SCHEMA identity AUTHORIZATION identity_owner;

CREATE ROLE audit_owner LOGIN PASSWORD :'audit_owner_password';
CREATE ROLE audit_writer LOGIN PASSWORD :'audit_writer_password';
CREATE SCHEMA audit AUTHORIZATION audit_owner;
SQL
