-- 保留迁入账号的纯字母 UID，继续拒绝纯数字、大小写混用和非十二位标识符
ALTER TABLE users
    DROP CONSTRAINT users_uid_check,
    ADD CONSTRAINT users_uid_check CHECK (
        uid COLLATE "C" ~ '^[a-z0-9]{12}$' AND uid COLLATE "C" ~ '[a-z]'
    );
