-- Add the input character set the wallet should use when entering the transaction code.
ALTER TABLE CREDENTIAL_OFFER ADD COLUMN tx_code_input_mode  TEXT DEFAULT NULL;
