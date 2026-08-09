-- #339: persist the sealed-envelope route_tag so the Core route_index can be
-- rebuilt at startup without loading every MLS group. Nullable: GroupV2 rows and
-- pre-#339 rows have no tag (the Core falls back to deriving it from the group).
ALTER TABLE conversations ADD COLUMN route_tag TEXT;
