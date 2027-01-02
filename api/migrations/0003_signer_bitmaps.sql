-- A checkpoint's signers as one bitmap on its row, instead of a row per
-- signer: bit `rank % 8` (from the lowest) of byte `rank / 8`, as onchain,
-- without trailing zero bytes.

ALTER TABLE checkpoints ADD COLUMN signers BYTEA NOT NULL DEFAULT '';
-- The ranks this event added, for a finalization indexed after it.
ALTER TABLE quorum_updates ADD COLUMN signers BYTEA NOT NULL DEFAULT '';

-- Whether `rank` is in the bitmap (`get_bit` fails past its end).
CREATE FUNCTION has_rank(signers BYTEA, rank INTEGER) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN rank < 8 * length(signers) THEN get_bit(signers, rank) = 1 ELSE FALSE END
$$;

DO $$
DECLARE
    q RECORD;
    r INTEGER;
    b BYTEA;
BEGIN
    FOR q IN SELECT quorum, array_agg(rank) AS ranks FROM quorum_signers GROUP BY quorum LOOP
        b := decode(repeat('00', (SELECT max(x) FROM unnest(q.ranks) x) / 8 + 1), 'hex');
        FOREACH r IN ARRAY q.ranks LOOP
            b := set_bit(b, r, 1);
        END LOOP;
        UPDATE checkpoints SET signers = b WHERE quorum = q.quorum;
        IF NOT FOUND THEN
            UPDATE quorum_updates SET signers = b WHERE quorum = q.quorum;
        END IF;
    END LOOP;
END
$$;

DROP TABLE quorum_signers;
