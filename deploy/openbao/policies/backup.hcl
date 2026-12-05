# backup-shipper (Story 12.1): takes the OpenBao Raft snapshot that goes off the server with each
# backup set, and signs that set's manifest with dep-records. Nothing else: no key, no other sys/
# path, and no restore. Taking a snapshot needs read alone; OpenBao 2.7.2 asks no sudo for it
# (PolicyMatrixTests). The snapshot is barrier-encrypted: it opens only with the Master Key
# generation it was taken under.

path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}

# The backup manifest is an off-server record (AD-17).
path "transit/sign/dep-records" {
  capabilities = ["update"]
}
