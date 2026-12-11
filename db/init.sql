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
-- 修正：開発 DB にはダミー値だけを置く（本番の値と紐付かない。開発では本番の連携先を呼ばない）
CREATE TABLE partner_credentials (
    partner_code  TEXT PRIMARY KEY,
    partner_label TEXT NOT NULL,
    api_key       TEXT,
    app_id        TEXT,
    note          TEXT
);

INSERT INTO partner_credentials VALUES
    ('mall_a', 'デモモールA', 'dummy-apikey-mall-a', 'dummy-appid-mall-a', 'ダミー値（本番と無関係）'),
    ('mall_b', 'デモモールB', 'dummy-apikey-mall-b', 'dummy-appid-mall-b', 'ダミー値（本番と無関係）'),
    ('ship_c', 'デモ配送C',   'dummy-apikey-ship-c', 'dummy-appid-ship-c', 'ダミー値（本番と無関係）');

-- 管理者アカウント
-- 修正：ソルトもパスワードも開発専用のダミー値から作る（本番のハッシュと一致しない）
CREATE TABLE admin_accounts (
    login         TEXT PRIMARY KEY,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL
);

INSERT INTO admin_accounts (login, password_salt, password_hash)
SELECT login, salt, encode(sha256(convert_to(salt || pass, 'UTF8')), 'hex')
FROM (VALUES
    ('admin_alpha', 'dummy-salt-a1', 'dummy-password-not-for-login-a'),
    ('admin_bravo', 'dummy-salt-b2', 'dummy-password-not-for-login-b')
) AS v(login, salt, pass);

-- アプリ用のロール
-- 修正：パスワードはここに書かず、02_app_role.sh が環境変数 LAB_DB_APP_PASSWORD から設定する
CREATE ROLE lab_app LOGIN;
GRANT SELECT ON test_orders, partner_credentials TO lab_app;
