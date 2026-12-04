path "database/static-creds/control-db" {
  capabilities = ["read"]
}

path "database/static-roles/demo-db" {
  capabilities = ["read"]
}

path "database/rotate-role/demo-db" {
  capabilities = ["update"]
}

path "passguard-kv/metadata/" {
  capabilities = ["list"]
}

path "passguard-kv/metadata/+" {
  capabilities = ["read"]
}

path "passguard-kv/data/+" {
  capabilities = ["create", "read", "update"]
}
