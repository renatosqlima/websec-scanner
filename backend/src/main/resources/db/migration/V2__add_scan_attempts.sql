-- Processing attempts by the worker; after 3 failures the scan is FAILED and the message goes to the DLQ.
ALTER TABLE scan ADD COLUMN attempts SMALLINT NOT NULL DEFAULT 0;
