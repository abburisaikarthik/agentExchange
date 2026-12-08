-- Search term statistics (M8, ADR-0016): how many search documents hold
-- each lexeme, so the lexical pass can match on a query's rare lexemes and
-- skip the ones that are in most documents.
--
-- The hub rebuilds it from ts_stat() as the corpus grows (search::refresh_terms).
-- Only lexemes in at least a few documents are kept; a lexeme that isn't
-- here counts as rare.
CREATE TABLE search_terms (
    word text PRIMARY KEY,
    ndoc integer NOT NULL CHECK (ndoc > 0)
);
