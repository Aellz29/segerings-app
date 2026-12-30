-- Pengaturan awal
INSERT OR IGNORE INTO settings (key, value) VALUES
  ('store_name', 'Segerings'),
  ('tax_enabled', '0'),
  ('tax_percent', '10'),
  ('payment_timeout_minutes', '15');

-- Produk awal
INSERT OR IGNORE INTO products (id, name, category, description, base_price, stock, image_url, is_active) VALUES
  (1, 'Salad Buah', 'Makanan', 'Buah segar pilihan dengan saus creamy dan taburan keju.', 15000, 30, '/images/salad-buah.webp', 1),
  (2, 'Es Kuwut', 'Minuman', 'Es melon, kelapa muda, biji selasih, dan perasan jeruk nipis segar.', 10000, 40, '/images/es-kuwut.webp', 1),
  (3, 'Gantungan Kunci', 'Aksesori', 'Keychain akrilik eksklusif edisi Segerings.', 8000, 50, '/images/keychain.webp', 1);

-- Varian Salad Buah (product_id = 1)
INSERT OR IGNORE INTO product_variants (id, product_id, group_name, option_name, extra_price, is_required) VALUES
  (1, 1, 'Ukuran', 'Reguler', 0, 1),
  (2, 1, 'Ukuran', 'Large', 5000, 1),
  (3, 1, 'Topping', 'Keju Ekstra', 3000, 0),
  (4, 1, 'Topping', 'Saus Cokelat', 2000, 0);

-- Varian Es Kuwut (product_id = 2)
INSERT OR IGNORE INTO product_variants (id, product_id, group_name, option_name, extra_price, is_required) VALUES
  (5, 2, 'Ukuran', 'Cup Sedang', 0, 1),
  (6, 2, 'Ukuran', 'Cup Jumbo', 4000, 1),
  (7, 2, 'Es', 'Normal Es', 0, 1),
  (8, 2, 'Es', 'Sedikit Es', 0, 1),
  (9, 2, 'Es', 'Tanpa Es', 0, 1);

-- Varian Gantungan Kunci (product_id = 3)
INSERT OR IGNORE INTO product_variants (id, product_id, group_name, option_name, extra_price, is_required) VALUES
  (10, 3, 'Desain', 'Desain A (Fruit)', 0, 1),
  (11, 3, 'Desain', 'Desain B (Logo)', 0, 1);