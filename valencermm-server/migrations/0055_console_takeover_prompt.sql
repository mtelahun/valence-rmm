-- Whether the person at the screen must agree before a Console Takeover starts.
ALTER TABLE environments ADD COLUMN prompt_console_takeover boolean NOT NULL DEFAULT true;
