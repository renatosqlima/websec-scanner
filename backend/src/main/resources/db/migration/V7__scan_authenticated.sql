-- Scans that ran the access-control check with two test accounts. The credentials themselves are
-- never stored: they travel sealed in the queue message and live only in the worker's memory.
ALTER TABLE scan ADD COLUMN authenticated boolean NOT NULL DEFAULT false;
