-- Teaching lab schema (fictional data only).
CREATE ROLE lab_shop_app LOGIN PASSWORD 'lab_shop_app_demo_pass';

CREATE TABLE members (
    member_id   serial PRIMARY KEY,
    full_name   text NOT NULL,
    postal_code text NOT NULL,
    address     text NOT NULL,
    phone       text NOT NULL,
    email       text NOT NULL UNIQUE,
    password    text NOT NULL,          -- stored exactly as the member typed it
    birth_date  date,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE member_sessions (
    token      text PRIMARY KEY,
    member_id  integer NOT NULL REFERENCES members (member_id),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE orders (
    order_id   serial PRIMARY KEY,
    member_id  integer REFERENCES members (member_id),
    amount     integer NOT NULL,
    status     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Prepared for monitoring, but nothing writes to it in this branch.
CREATE TABLE security_alerts (
    alert_id    serial PRIMARY KEY,
    alert_kind  text NOT NULL,
    target_ref  text NOT NULL,
    detail      text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO members (full_name, postal_code, address, phone, email, password, birth_date) VALUES
    ('山田 太郎', '000-0001', '東京都サンプル区サンプル町1-1-1', '090-0000-0011', 'taro.yamada@example.invalid', 'yamada-demo-pass', '1990-04-01'),
    ('佐藤 花子', '000-0002', '東京都サンプル区みほん町2-2-2', '090-0000-0012', 'hanako.sato@example.invalid', 'sato-demo-pass', NULL),
    ('鈴木 一郎', '000-0003', '東京都サンプル区ためし町3-3-3', '090-0000-0013', 'ichiro.suzuki@example.invalid', 'suzuki-demo-pass', '1985-11-23');

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_shop_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_shop_app;
