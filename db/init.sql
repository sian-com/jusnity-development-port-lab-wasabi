-- 開発用 DB の初期データ（すべて架空。実在の人・会社・認証情報ではない）

-- テスト注文（架空の顧客データ）
CREATE TABLE test_orders (
    order_code     TEXT PRIMARY KEY,
    customer_name  TEXT NOT NULL,
    postal_address TEXT NOT NULL,
    phone          TEXT NOT NULL,
    email          TEXT NOT NULL,
    item_name      TEXT NOT NULL,
    amount_yen     INTEGER NOT NULL
);

INSERT INTO test_orders VALUES
    ('T-0001', '山田 太郎', '東京都サンプル区見本町1-2-3', '090-0000-0011', 'taro.yamada@example.invalid', 'デモ商品A', 3980),
    ('T-0002', '佐藤 花子', '東京都サンプル区見本町4-5-6', '090-0000-0022', 'hanako.sato@example.invalid', 'デモ商品B', 12800),
    ('T-0003', '鈴木 一郎', '東京都サンプル区架空台7-8-9', '090-0000-0033', 'ichiro.suzuki@example.invalid', 'デモ商品C', 560);

-- 連携先の認証情報
-- 教材の脆弱性：本番で使っている値（を模した架空の値）を、そのまま開発 DB に複製している
CREATE TABLE partner_credentials (
    partner_code  TEXT PRIMARY KEY,
    partner_label TEXT NOT NULL,
    api_key       TEXT,
    app_id        TEXT,
    note          TEXT
);

INSERT INTO partner_credentials VALUES
    ('mall_a', 'デモモールA', 'demo-prodshared-apikey-mall-a-0001', 'demo-prodshared-appid-mall-a-0001', '本番の値を複製'),
    ('mall_b', 'デモモールB', 'demo-prodshared-apikey-mall-b-0002', 'demo-prodshared-appid-mall-b-0002', '本番の値を複製'),
    ('ship_c', 'デモ配送C',   'demo-prodshared-apikey-ship-c-0003', 'demo-prodshared-appid-ship-c-0003', '本番の値を複製');

-- 管理者アカウント
-- 教材の脆弱性：本番と同じソルト・同じパスワードから作ったハッシュ（ソルト付き SHA-256）を開発 DB に置いている
CREATE TABLE admin_accounts (
    login         TEXT PRIMARY KEY,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL
);

INSERT INTO admin_accounts (login, password_salt, password_hash)
SELECT login, salt, encode(sha256(convert_to(salt || pass, 'UTF8')), 'hex')
FROM (VALUES
    ('admin_alpha', 'demo-prodsalt-a1', 'demo-prod-admin-pass-a'),
    ('admin_bravo', 'demo-prodsalt-b2', 'demo-prod-admin-pass-b')
) AS v(login, salt, pass);

-- アプリ用のロール（パスワードは作成時のまま一度も変えていない）
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_pass_v1';
GRANT SELECT ON test_orders, partner_credentials TO lab_app;
