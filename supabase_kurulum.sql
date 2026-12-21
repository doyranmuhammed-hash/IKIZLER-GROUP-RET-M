-- ============================================================================
-- İKİZLER GROUP ÜRETİM · Supabase kurulum betiği
-- Supabase Dashboard > SQL Editor > New query: tamamını yapıştırıp bir kez çalıştırın.
--
-- Tablolar: kullanicilar, urunler, sac_stok (+ stok_hareketleri), kaliplar,
--           siparisler (+ siparis_kalemleri), depo, sevkiyat_gecmisi (görünüm)
-- Güvenlik: Supabase Auth + satır düzeyi güvenlik (RLS). Şifreler tabloda tutulmaz.
--
-- BU DOSYA TEK KURULUM DOSYASIDIR (eski profiles betiği ile birleştirildi).
-- Tekrar çalıştırmak güvenlidir; mevcut veriyi silmez.
--
-- GİRİŞ KURALLARI (uygulama ile uyumlu):
--  * Kullanıcıları YALNIZCA YÖNETİCİ oluşturur (uygulama > Yönetici > Kullanıcı ekle).
--    Kullanıcı adı + şifre verilir; kullanıcı adı@ikizler.local olarak saklanır.
--  * Kendi kendine kayıt olan hesap veriye erişemez (aktif = false). Ayrıca Supabase'te
--    "Allow new users to sign up" KAPATILMALI.
--  * İlk yönetici: dosyanın en altındaki yonetici_kur komutuyla oluşturulur.
-- ============================================================================

create extension if not exists pgcrypto with schema extensions;

-- ----------------------------------------------------------------------------
-- 0. Ortak tetikleyici: güncellendi sütununu otomatik yenile
-- ----------------------------------------------------------------------------
create or replace function public.guncellendi_ayarla()
returns trigger language plpgsql as $$
begin
  new.guncellendi := now();
  return new;
end $$;

-- ----------------------------------------------------------------------------
-- 1. KULLANICILAR (profil tablosu; giriş bilgileri auth.users içinde durur)
-- ----------------------------------------------------------------------------
create table if not exists public.kullanicilar (
  id              uuid primary key references auth.users(id) on delete cascade,
  kullanici_adi   text not null,
  rol             text not null default 'user' check (rol in ('admin','user')),
  unvan           text check (unvan is null or unvan in
                    ('Satın Alma','Depo Birimi Müdürü','Üretim Müdürü','Rollform Üretim','Preshane')),
  yetki_stok      boolean not null default false,
  yetki_sevkiyat  boolean not null default false,
  yetki_katalog   boolean not null default false,
  yetki_depo      boolean not null default false,
  aktif           boolean not null default true,
  olusturuldu     timestamptz not null default now(),
  guncellendi     timestamptz not null default now()
);
-- Tablo daha önce kısmen kurulduysa eksik sütunları tamamla
alter table public.kullanicilar
  add column if not exists kullanici_adi  text,
  add column if not exists rol            text not null default 'user',
  add column if not exists unvan          text,
  add column if not exists yetki_stok     boolean not null default false,
  add column if not exists yetki_sevkiyat boolean not null default false,
  add column if not exists yetki_katalog  boolean not null default false,
  add column if not exists yetki_depo     boolean not null default false,
  add column if not exists aktif          boolean not null default true,
  add column if not exists olusturuldu    timestamptz not null default now(),
  add column if not exists guncellendi    timestamptz not null default now();
create unique index if not exists kullanicilar_ad_uq on public.kullanicilar (lower(kullanici_adi));

-- Profil satırı açar. Kullanıcı adı: @ikizler.local ise @ öncesi, değilse e-posta.
-- Aynı ad zaten varsa sonuna kısa bir ek getirir (profilsiz kullanıcı kalmaz).
create or replace function public.profil_ac(p_id uuid, p_email text, p_rol text, p_aktif boolean)
returns void language plpgsql security definer set search_path = public as $$
declare
  v_ad text := case
    when lower(split_part(coalesce(p_email,''), '@', 2)) = 'ikizler.local' then split_part(p_email, '@', 1)
    else coalesce(nullif(p_email,''), p_id::text) end;
begin
  begin
    insert into public.kullanicilar (id, kullanici_adi, rol, aktif)
    values (p_id, v_ad, p_rol, p_aktif) on conflict (id) do nothing;
  exception when unique_violation then
    insert into public.kullanicilar (id, kullanici_adi, rol, aktif)
    values (p_id, v_ad || '-' || substr(p_id::text, 1, 4), p_rol, p_aktif) on conflict (id) do nothing;
  end;
end $$;

-- Auth'a yeni kullanıcı eklenince: aktif yönetici yoksa ilk kayıt yönetici, diğerleri bekleyen.
create or replace function public.yeni_kullanici()
returns trigger language plpgsql security definer set search_path = public as $$
declare v_ilk boolean;
begin
  perform pg_advisory_xact_lock(7311);
  v_ilk := not exists (select 1 from public.kullanicilar where rol = 'admin' and aktif);
  perform public.profil_ac(new.id, new.email, case when v_ilk then 'admin' else 'user' end, v_ilk);
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;   -- eski profiles betiğinin tetikleyicisi
drop trigger if exists auth_yeni_kullanici on auth.users;
drop trigger if exists auth_yeni_kullanici on auth.users;
create trigger auth_yeni_kullanici
  after insert on auth.users
  for each row execute function public.yeni_kullanici();

-- Eski "profiles" tablosu varsa (önceki betik) rol / ünvan / yetkileri buraya taşı
do $$
begin
  if to_regclass('public.profiles') is not null then
    begin
      insert into public.kullanicilar
        (id, kullanici_adi, rol, unvan, yetki_stok, yetki_sevkiyat, yetki_katalog, yetki_depo, aktif)
      select p.id,
             case when lower(split_part(coalesce(p.email,''), '@', 2)) = 'ikizler.local'
                  then split_part(p.email, '@', 1) else coalesce(nullif(p.email,''), p.id::text) end,
             case when p.role = 'admin' then 'admin' else 'user' end,
             case when p.title in ('Satın Alma','Depo Birimi Müdürü','Üretim Müdürü','Rollform Üretim','Preshane')
                  then p.title else null end,
             coalesce(p.perms->>'stock','')  = 'true',
             coalesce(p.perms->>'sevk','')   = 'true',
             coalesce(p.perms->>'cat','')    = 'true',
             coalesce(p.perms->>'depo','')   = 'true',
             true
      from public.profiles p
      where exists (select 1 from auth.users u where u.id = p.id)
      on conflict do nothing;
    exception when others then
      raise notice 'profiles tablosu taşınamadı, atlandı: %', sqlerrm;
    end;
  end if;
end $$;

-- Profili olmayan mevcut hesaplar için profil aç (aktif yönetici yoksa en eskisi yönetici, diğerleri bekleyen)
do $$
declare r record; v_ilk boolean;
begin
  for r in select u.id, u.email from auth.users u
           where not exists (select 1 from public.kullanicilar k where k.id = u.id)
           order by u.created_at loop
    v_ilk := not exists (select 1 from public.kullanicilar where rol = 'admin' and aktif);
    perform public.profil_ac(r.id, r.email, case when v_ilk then 'admin' else 'user' end, v_ilk);
  end loop;
end $$;

-- E-posta onayı beklediği için giriş yapamayan mevcut hesapları onaylı say
update auth.users set email_confirmed_at = now() where email_confirmed_at is null;

-- ----------------------------------------------------------------------------
-- 2. Yetki yardımcıları (RLS kuralları bunları kullanır)
-- ----------------------------------------------------------------------------
create or replace function public.aktif_kullanici_mi()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.kullanicilar where id = auth.uid() and aktif);
$$;

create or replace function public.yonetici_mi()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.kullanicilar
                 where id = auth.uid() and aktif and rol = 'admin');
$$;

-- bolum: 'stok' | 'sevkiyat' | 'katalog' | 'depo'  (yönetici her bölümde yetkilidir)
create or replace function public.yetkili_mi(bolum text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.kullanicilar k
    where k.id = auth.uid() and k.aktif
      and (k.rol = 'admin' or case bolum
             when 'stok'     then k.yetki_stok
             when 'sevkiyat' then k.yetki_sevkiyat
             when 'katalog'  then k.yetki_katalog
             when 'depo'     then k.yetki_depo
             else false end)
  );
$$;

-- Yönetici kullanıcıyı tamamen siler (profil + giriş hesabı). Kendini ve son yöneticiyi silemez.
create or replace function public.kullanici_sil(p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.yonetici_mi() then raise exception 'Bu işlem için yönetici olmalısınız.'; end if;
  if p_id = auth.uid() then raise exception 'Kendi hesabınızı silemezsiniz.'; end if;
  if (select rol from public.kullanicilar where id = p_id) = 'admin'
     and (select count(*) from public.kullanicilar where rol = 'admin' and aktif) <= 1 then
    raise exception 'Son yönetici silinemez.';
  end if;
  delete from auth.users where id = p_id;
end $$;

-- ----------------------------------------------------------------------------
-- 2b. YÖNETİCİNİN KULLANICI OLUŞTURMASI (uygulamadan rpc ile çağrılır)
-- ----------------------------------------------------------------------------
-- İç fonksiyon: giriş hesabını + profili açar. Uygulamadan DOĞRUDAN çağrılamaz (aşağıda iptal edilir).
create or replace function public.kullanici_olustur_ic(
  p_mail text, p_sifre text, p_rol text, p_unvan text,
  p_stok boolean, p_sevk boolean, p_katalog boolean, p_depo boolean
) returns uuid language plpgsql security definer set search_path = public as $$
declare
  v_id uuid := gen_random_uuid();
  v_mail text := lower(trim(p_mail));
  c text;
begin
  if exists (select 1 from auth.users where lower(email) = v_mail) then
    raise exception 'Bu kullanıcı adı zaten var.';
  end if;

  insert into auth.users
    (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
     raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
     confirmation_token, recovery_token, email_change_token_new, email_change)
  values
    ('00000000-0000-0000-0000-000000000000', v_id, 'authenticated', 'authenticated', v_mail,
     extensions.crypt(p_sifre, extensions.gen_salt('bf')), now(),
     '{"provider":"email","providers":["email"]}'::jsonb, '{}'::jsonb, now(), now(),
     '', '', '', '');

  -- Sürüme göre bulunan ek belirteç sütunlarını boş metne çevir (NULL giriş hatası yapar)
  foreach c in array array['email_change_token_current','phone_change','phone_change_token','reauthentication_token'] loop
    begin
      execute format('update auth.users set %I = %L where id = %L', c, '', v_id);
    exception when undefined_column then null;
    end;
  end loop;

  insert into auth.identities
    (id, user_id, provider_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
  values
    (gen_random_uuid(), v_id, v_id::text,
     jsonb_build_object('sub', v_id::text, 'email', v_mail, 'email_verified', true, 'phone_verified', false),
     'email', now(), now(), now());

  -- Tetikleyici bekleyen profil açmış olabilir; yönetici ayarlarını uygula
  perform public.profil_ac(v_id, v_mail, 'user', true);
  update public.kullanicilar
     set rol = case when p_rol = 'admin' then 'admin' else 'user' end,
         unvan = nullif(p_unvan, ''),
         yetki_stok = coalesce(p_stok, false), yetki_sevkiyat = coalesce(p_sevk, false),
         yetki_katalog = coalesce(p_katalog, false), yetki_depo = coalesce(p_depo, false),
         aktif = true
   where id = v_id;
  return v_id;
end $$;

-- Uygulamadaki "Kullanıcı ekle" düğmesi bunu çağırır (yalnızca yönetici).
create or replace function public.kullanici_olustur(
  p_ad text, p_sifre text, p_rol text default 'user', p_unvan text default null,
  p_stok boolean default false, p_sevk boolean default false,
  p_katalog boolean default false, p_depo boolean default false
) returns uuid language plpgsql security definer set search_path = public as $$
declare v_ad text := lower(trim(coalesce(p_ad, '')));
begin
  if not public.yonetici_mi() then raise exception 'Bu işlem için yönetici olmalısınız.'; end if;
  if v_ad !~ '^[a-z0-9._-]{3,40}$' then
    raise exception 'Kullanıcı adı en az 3 karakter olmalı; yalnızca harf, rakam, nokta, tire ve alt çizgi kullanın.';
  end if;
  if length(coalesce(p_sifre, '')) < 6 then raise exception 'Şifre en az 6 karakter olmalı.'; end if;
  if coalesce(p_unvan, '') not in ('', 'Satın Alma', 'Depo Birimi Müdürü', 'Üretim Müdürü', 'Rollform Üretim', 'Preshane') then
    raise exception 'Geçersiz ünvan.';
  end if;
  if exists (select 1 from public.kullanicilar where lower(kullanici_adi) = v_ad) then
    raise exception 'Bu kullanıcı adı zaten var.';
  end if;
  return public.kullanici_olustur_ic(v_ad || '@ikizler.local', p_sifre, p_rol, p_unvan,
                                     p_stok, p_sevk, p_katalog, p_depo);
end $$;

-- Yönetici, herhangi bir kullanıcının şifresini değiştirir.
create or replace function public.kullanici_sifre(p_id uuid, p_sifre text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.yonetici_mi() then raise exception 'Bu işlem için yönetici olmalısınız.'; end if;
  if length(coalesce(p_sifre, '')) < 6 then raise exception 'Şifre en az 6 karakter olmalı.'; end if;
  update auth.users
     set encrypted_password = extensions.crypt(p_sifre, extensions.gen_salt('bf')), updated_at = now()
   where id = p_id;
  if not found then raise exception 'Kullanıcı bulunamadı.'; end if;
end $$;

-- İLK YÖNETİCİ / KURTARMA: yalnızca Supabase SQL Editor'den çalışır (uygulamadan çağrılamaz).
-- Hesap yoksa oluşturur; varsa şifresini sıfırlar, yönetici ve aktif yapar.
create or replace function public.yonetici_kur(p_ad text, p_sifre text)
returns text language plpgsql security definer set search_path = public as $$
declare v_ad text := lower(trim(coalesce(p_ad, ''))); v_mail text; v_id uuid;
begin
  if session_user not in ('postgres', 'supabase_admin') then
    raise exception 'Bu komut yalnızca Supabase SQL Editor''den çalıştırılabilir.';
  end if;
  if position('@' in v_ad) > 0 then v_mail := v_ad;
  else
    if v_ad !~ '^[a-z0-9._-]{3,40}$' then
      raise exception 'Kullanıcı adı en az 3 karakter olmalı; yalnızca harf, rakam, nokta, tire ve alt çizgi kullanın.';
    end if;
    v_mail := v_ad || '@ikizler.local';
  end if;
  if length(coalesce(p_sifre, '')) < 6 then raise exception 'Şifre en az 6 karakter olmalı.'; end if;

  select id into v_id from auth.users where lower(email) = v_mail;
  if v_id is null then
    v_id := public.kullanici_olustur_ic(v_mail, p_sifre, 'admin', null, true, true, true, true);
  else
    update auth.users
       set encrypted_password = extensions.crypt(p_sifre, extensions.gen_salt('bf')),
           email_confirmed_at = coalesce(email_confirmed_at, now()), updated_at = now()
     where id = v_id;
    perform public.profil_ac(v_id, v_mail, 'admin', true);
    update public.kullanicilar set rol = 'admin', aktif = true where id = v_id;
  end if;
  return 'Yönetici hazır. Kullanıcı adı: ' || split_part(v_mail, '@', 1) || '  (e-posta: ' || v_mail || ')';
end $$;

-- Gizli yönetici panelinden ilk yönetici kaydı: YALNIZCA sistemde hiç aktif yönetici yokken çalışır.
-- Yönetici kurulduktan sonra bu fonksiyon hata verir (kimse yeni yönetici ilan edemez).
create or replace function public.yonetici_var_mi()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.kullanicilar where rol = 'admin' and aktif);
$$;

create or replace function public.ilk_yonetici_olustur(p_ad text, p_sifre text)
returns void language plpgsql security definer set search_path = public as $$
declare v_ad text := lower(trim(coalesce(p_ad, '')));
begin
  perform pg_advisory_xact_lock(7311);
  if public.yonetici_var_mi() then
    raise exception 'Yönetici zaten kurulu. Yeni yönetici eklemek için mevcut yöneticiyle giriş yapın.';
  end if;
  if v_ad !~ '^[a-z0-9._-]{3,40}$' then
    raise exception 'Kullanıcı adı en az 3 karakter olmalı; yalnızca harf, rakam, nokta, tire ve alt çizgi kullanın.';
  end if;
  if length(coalesce(p_sifre, '')) < 6 then raise exception 'Şifre en az 6 karakter olmalı.'; end if;
  perform public.kullanici_olustur_ic(v_ad || '@ikizler.local', p_sifre, 'admin', null, true, true, true, true);
end $$;

-- ----------------------------------------------------------------------------
-- 3. ÜRÜNLER (elle eklenen ve düzenlenen katalog ürünleri)
--    Not: ikizlersera.com.tr'den gelen 256 hazır ürün uygulama kodunda kalır.
-- ----------------------------------------------------------------------------
create table if not exists public.urunler (
  id                 text primary key,
  ad                 text not null,
  kategori           text,
  olcu_model         text,
  urun_kodu          text,
  teknik_ozellikler  text,
  resim_yolu         text,
  ozel               boolean not null default true,
  olusturan          uuid references public.kullanicilar(id) on delete set null,
  olusturuldu        timestamptz not null default now(),
  guncellendi        timestamptz not null default now()
);

-- ----------------------------------------------------------------------------
-- 4. SAC STOK (rulolar) ve STOK HAREKETLERİ
-- ----------------------------------------------------------------------------
create table if not exists public.sac_stok (
  id                    uuid primary key default gen_random_uuid(),
  kod                   text not null,
  kalinlik_mm           numeric(8,2),
  en_mm                 numeric(8,2),
  kg                    numeric(12,2) not null default 0,
  adet                  integer not null default 0 check (adet >= 0),
  resim_yolu            text,
  giris_kullanicilari   uuid[] not null default '{}',   -- boşsa "stok yetkisi olanlar"
  cikis_kullanicilari   uuid[] not null default '{}',   -- boşsa "stok yetkisi olanlar"
  olusturan             uuid references public.kullanicilar(id) on delete set null,
  olusturuldu           timestamptz not null default now(),
  guncellendi           timestamptz not null default now()
);
create index if not exists sac_stok_kod_idx on public.sac_stok (lower(kod));

create table if not exists public.stok_hareketleri (
  id             bigint generated always as identity primary key,
  stok_id        uuid not null references public.sac_stok(id) on delete cascade,
  rulo_kodu      text not null,
  tur            text not null check (tur in ('giris','cikis','duzeltme')),
  giris_adedi    integer not null default 0 check (giris_adedi >= 0),
  cikis_adedi    integer not null default 0 check (cikis_adedi >= 0),
  kalan          integer not null check (kalan >= 0),
  kullanici_id   uuid references public.kullanicilar(id) on delete set null,
  kullanici_adi  text,
  musteri        text,
  aciklama       text,
  tarih          timestamptz not null default now()
);
create index if not exists stok_hareketleri_stok_idx  on public.stok_hareketleri (stok_id, tarih desc);
create index if not exists stok_hareketleri_tarih_idx on public.stok_hareketleri (tarih desc);

-- Rulo tanımlanırken başlangıç adedi varsa "Düzeltme · İlk tanım" kaydı otomatik açılır.
create or replace function public.rulo_ilk_hareket()
returns trigger language plpgsql security definer set search_path = public as $$
declare v_ad text;
begin
  if new.adet > 0 then
    select kullanici_adi into v_ad from public.kullanicilar where id = auth.uid();
    insert into public.stok_hareketleri
      (stok_id, rulo_kodu, tur, giris_adedi, cikis_adedi, kalan, kullanici_id, kullanici_adi, aciklama)
    values (new.id, new.kod, 'duzeltme', new.adet, 0, new.adet, auth.uid(), v_ad, 'İlk tanım');
  end if;
  return new;
end $$;

drop trigger if exists sac_stok_ilk_hareket on public.sac_stok;
create trigger sac_stok_ilk_hareket
  after insert on public.sac_stok
  for each row execute function public.rulo_ilk_hareket();

-- Adet yalnızca stok_hareketi() fonksiyonu üzerinden değişebilir (kayıtsız değişiklik olmaz).
create or replace function public.adet_koruma()
returns trigger language plpgsql as $$
begin
  if new.adet is distinct from old.adet
     and coalesce(current_setting('app.stok_fn', true), '') <> '1' then
    raise exception 'Stok adedi yalnızca stok hareketi ile değiştirilebilir.';
  end if;
  return new;
end $$;

drop trigger if exists sac_stok_adet_koruma on public.sac_stok;
create trigger sac_stok_adet_koruma
  before update on public.sac_stok
  for each row execute function public.adet_koruma();

-- Giriş / çıkış / düzeltme: yetkiyi kontrol eder, adedi günceller, hareketi yazar (tek işlem).
--   giris, cikis : p_adet pozitif
--   duzeltme     : yalnızca yönetici; p_adet işaretli fark (+5 / -2)
create or replace function public.stok_hareketi(
  p_stok_id  uuid,
  p_tur      text,
  p_adet     integer,
  p_musteri  text default null,
  p_aciklama text default null
) returns public.stok_hareketleri
language plpgsql security definer set search_path = public as $$
declare
  v_uid   uuid := auth.uid();
  v_kul   public.kullanicilar;
  v_rulo  public.sac_stok;
  v_liste uuid[];
  v_yeni  integer;
  v_h     public.stok_hareketleri;
begin
  select * into v_kul from public.kullanicilar where id = v_uid and aktif;
  if not found then raise exception 'Giriş yapmanız gerekiyor.'; end if;

  if p_tur not in ('giris','cikis','duzeltme') then
    raise exception 'Geçersiz hareket türü.';
  end if;
  if p_adet is null or p_adet = 0 then
    raise exception 'Adet sıfır olamaz.';
  end if;
  if p_tur in ('giris','cikis') and p_adet < 0 then
    raise exception 'Adet pozitif olmalı.';
  end if;

  select * into v_rulo from public.sac_stok where id = p_stok_id for update;
  if not found then raise exception 'Rulo bulunamadı.'; end if;

  if v_kul.rol <> 'admin' then
    if p_tur = 'duzeltme' then
      raise exception 'Düzeltmeyi yalnızca yönetici yapabilir.';
    end if;
    v_liste := case p_tur when 'giris' then v_rulo.giris_kullanicilari
                          else v_rulo.cikis_kullanicilari end;
    if cardinality(v_liste) > 0 then
      if not (v_uid = any (v_liste)) then
        raise exception 'Bu rulo için % yetkiniz yok.', case p_tur when 'giris' then 'giriş' else 'çıkış' end;
      end if;
    elsif not v_kul.yetki_stok then
      raise exception 'Stok yetkiniz yok.';
    end if;
  end if;

  v_yeni := v_rulo.adet + case p_tur when 'cikis' then -p_adet else p_adet end;
  if v_yeni < 0 then
    raise exception 'Yetersiz stok: mevcut % adet.', v_rulo.adet;
  end if;

  perform set_config('app.stok_fn', '1', true);
  update public.sac_stok set adet = v_yeni where id = p_stok_id;

  insert into public.stok_hareketleri
    (stok_id, rulo_kodu, tur, giris_adedi, cikis_adedi, kalan,
     kullanici_id, kullanici_adi, musteri, aciklama)
  values
    (p_stok_id, v_rulo.kod, p_tur,
     case when (p_tur = 'giris') or (p_tur = 'duzeltme' and p_adet > 0) then abs(p_adet) else 0 end,
     case when (p_tur = 'cikis') or (p_tur = 'duzeltme' and p_adet < 0) then abs(p_adet) else 0 end,
     v_yeni, v_uid, v_kul.kullanici_adi, p_musteri, p_aciklama)
  returning * into v_h;

  return v_h;
end $$;

-- ----------------------------------------------------------------------------
-- 5. KALIPLAR
-- ----------------------------------------------------------------------------
create table if not exists public.kaliplar (
  id           uuid primary key default gen_random_uuid(),
  baslik       text not null,
  siper_mm     numeric(8,2),
  aciklama     text,
  resim_yolu   text,
  olusturan    uuid references public.kullanicilar(id) on delete set null,
  olusturuldu  timestamptz not null default now(),
  guncellendi  timestamptz not null default now()
);

-- ----------------------------------------------------------------------------
-- 6. SEVK EDİLECEK SİPARİŞLER (+ kalemleri)
-- ----------------------------------------------------------------------------
create table if not exists public.siparisler (
  id              uuid primary key default gen_random_uuid(),
  siparis_no      text not null,
  musteri         text not null,
  gonderim_sekli  text check (gonderim_sekli is null or gonderim_sekli in
                    ('Ambar','Kargo','Müşteri tırı','Müşteri kendi teslim aldı')),
  durum           text not null default 'bekliyor'
                    check (durum in ('bekliyor','hazirlaniyor','hazir','tamamlandi','iptal')),
  olusturan       uuid references public.kullanicilar(id) on delete set null,
  olusturan_adi   text,
  olusturuldu     timestamptz not null default now(),
  guncellendi     timestamptz not null default now()
);
create index if not exists siparisler_no_idx    on public.siparisler (lower(siparis_no));
create index if not exists siparisler_durum_idx on public.siparisler (durum, olusturuldu desc);

create table if not exists public.siparis_kalemleri (
  id          uuid primary key default gen_random_uuid(),
  siparis_id  uuid not null references public.siparisler(id) on delete cascade,
  urun_id     text,
  urun_adi    text not null,
  adet        integer not null check (adet > 0),
  hazir       boolean not null default false,
  hazirlayan  uuid references public.kullanicilar(id) on delete set null,
  hazir_t     timestamptz
);
create index if not exists siparis_kalemleri_siparis_idx on public.siparis_kalemleri (siparis_id);

-- Depo yetkilisi yalnızca "hazır" işaretini değiştirebilir; hazır işaretlenince kim/ne zaman yazılır.
create or replace function public.kalem_kontrol()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if not public.yetkili_mi('sevkiyat') then
    if new.siparis_id is distinct from old.siparis_id
       or new.urun_id  is distinct from old.urun_id
       or new.urun_adi is distinct from old.urun_adi
       or new.adet     is distinct from old.adet then
      raise exception 'Sipariş kalemini değiştirme yetkiniz yok.';
    end if;
  end if;
  if new.hazir and not old.hazir then
    new.hazir_t := now();
    new.hazirlayan := auth.uid();
  elsif not new.hazir and old.hazir then
    new.hazir_t := null;
    new.hazirlayan := null;
  end if;
  return new;
end $$;

drop trigger if exists siparis_kalemleri_kontrol on public.siparis_kalemleri;
create trigger siparis_kalemleri_kontrol
  before update on public.siparis_kalemleri
  for each row execute function public.kalem_kontrol();

-- ----------------------------------------------------------------------------
-- 7. DEPO (hazırlanacak sevkiyatlar; her sipariş için otomatik bir satır)
-- ----------------------------------------------------------------------------
create table if not exists public.depo (
  siparis_id     uuid primary key references public.siparisler(id) on delete cascade,
  durum          text not null default 'bekliyor'
                   check (durum in ('bekliyor','hazirlaniyor','hazir','sevk_edildi')),
  hazirlayan     uuid references public.kullanicilar(id) on delete set null,
  hazirlayan_adi text,
  hazirlandi     timestamptz,
  sevk_edildi    timestamptz,
  not_metni      text,
  guncellendi    timestamptz not null default now()
);

create or replace function public.depo_olustur()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.depo (siparis_id) values (new.id) on conflict do nothing;
  return new;
end $$;

drop trigger if exists siparisler_depo_olustur on public.siparisler;
create trigger siparisler_depo_olustur
  after insert on public.siparisler
  for each row execute function public.depo_olustur();

-- Depo durumu değişince sipariş durumu eşitlenir; hazırlayan ve zaman damgaları yazılır.
create or replace function public.depo_guncelle()
returns trigger language plpgsql security definer set search_path = public as $$
declare v_ad text;
begin
  if new.durum is distinct from old.durum then
    select kullanici_adi into v_ad from public.kullanicilar where id = auth.uid();
    if new.durum in ('hazir','sevk_edildi') and new.hazirlandi is null then
      new.hazirlandi := now();
      new.hazirlayan := auth.uid();
      new.hazirlayan_adi := v_ad;
    end if;
    if new.durum = 'sevk_edildi' then
      new.sevk_edildi := now();
    end if;
    update public.siparisler
       set durum = case new.durum when 'sevk_edildi' then 'tamamlandi' else new.durum end
     where id = new.siparis_id;
  end if;
  return new;
end $$;

drop trigger if exists depo_durum_esitle on public.depo;
create trigger depo_durum_esitle
  before update on public.depo
  for each row execute function public.depo_guncelle();

-- Sevkiyat geçmişi: tamamlanmış siparişler
create or replace view public.sevkiyat_gecmisi with (security_invoker = true) as
select s.id as siparis_id, s.siparis_no, s.musteri, s.gonderim_sekli,
       s.olusturuldu, d.hazirlayan_adi, d.sevk_edildi,
       (select jsonb_agg(jsonb_build_object('urun', k.urun_adi, 'adet', k.adet) order by k.urun_adi)
          from public.siparis_kalemleri k where k.siparis_id = s.id) as kalemler
from public.siparisler s
join public.depo d on d.siparis_id = s.id
where s.durum = 'tamamlandi';

-- ----------------------------------------------------------------------------
-- 8. güncellendi tetikleyicileri
-- ----------------------------------------------------------------------------
do $$
declare t text;
begin
  foreach t in array array['kullanicilar','urunler','sac_stok','kaliplar','siparisler','depo'] loop
    execute format('drop trigger if exists %I on public.%I', t || '_guncellendi', t);
    execute format(
      'create trigger %I before update on public.%I for each row execute function public.guncellendi_ayarla()',
      t || '_guncellendi', t);
  end loop;
end $$;

-- ----------------------------------------------------------------------------
-- 9. SATIR DÜZEYİ GÜVENLİK (RLS)
-- ----------------------------------------------------------------------------
alter table public.kullanicilar       enable row level security;
alter table public.urunler            enable row level security;
alter table public.sac_stok           enable row level security;
alter table public.stok_hareketleri   enable row level security;
alter table public.kaliplar           enable row level security;
alter table public.siparisler         enable row level security;
alter table public.siparis_kalemleri  enable row level security;
alter table public.depo               enable row level security;

-- Eski/yinelenen kuralları temizle (betik tekrar çalıştırılabilsin)
do $$
declare r record;
begin
  for r in select tablename, policyname from pg_policies
           where schemaname = 'public'
             and tablename in ('kullanicilar','urunler','sac_stok','stok_hareketleri','kaliplar',
                               'siparisler','siparis_kalemleri','depo') loop
    execute format('drop policy %I on public.%I', r.policyname, r.tablename);
  end loop;
end $$;

-- Kullanıcılar: herkes yalnızca KENDİ satırını görür; tüm listeyi ve değişiklik
-- yetkisini yalnızca yönetici kullanır.
-- (Ekleme: Auth'a kullanıcı eklenince tetikleyici otomatik yapar.)
create policy "kullanicilar okuma"  on public.kullanicilar for select to authenticated
  using (id = auth.uid() or public.yonetici_mi());
create policy "kullanicilar yonetici guncelleme" on public.kullanicilar for update to authenticated
  using (public.yonetici_mi()) with check (public.yonetici_mi());
create policy "kullanicilar yonetici silme" on public.kullanicilar for delete to authenticated
  using (public.yonetici_mi());

-- Ürünler: okuma herkes, yazma katalog yetkisi
create policy "urunler okuma" on public.urunler for select to authenticated
  using (public.aktif_kullanici_mi());
create policy "urunler ekleme" on public.urunler for insert to authenticated
  with check (public.yetkili_mi('katalog'));
create policy "urunler guncelleme" on public.urunler for update to authenticated
  using (public.yetkili_mi('katalog')) with check (public.yetkili_mi('katalog'));
create policy "urunler silme" on public.urunler for delete to authenticated
  using (public.yetkili_mi('katalog'));

-- Sac stok: okuma herkes; ürün tanımı yalnızca yönetici (adet değişimi stok_hareketi() ile)
create policy "sac_stok okuma" on public.sac_stok for select to authenticated
  using (public.aktif_kullanici_mi());
create policy "sac_stok yonetici ekleme" on public.sac_stok for insert to authenticated
  with check (public.yonetici_mi());
create policy "sac_stok yonetici guncelleme" on public.sac_stok for update to authenticated
  using (public.yonetici_mi()) with check (public.yonetici_mi());
create policy "sac_stok yonetici silme" on public.sac_stok for delete to authenticated
  using (public.yonetici_mi());

-- Stok hareketleri: yalnızca okuma (yazma stok_hareketi() fonksiyonuyla)
create policy "stok_hareketleri okuma" on public.stok_hareketleri for select to authenticated
  using (public.aktif_kullanici_mi());

-- Kalıplar: okuma herkes, yazma yalnızca yönetici
create policy "kaliplar okuma" on public.kaliplar for select to authenticated
  using (public.aktif_kullanici_mi());
create policy "kaliplar yonetici ekleme" on public.kaliplar for insert to authenticated
  with check (public.yonetici_mi());
create policy "kaliplar yonetici guncelleme" on public.kaliplar for update to authenticated
  using (public.yonetici_mi()) with check (public.yonetici_mi());
create policy "kaliplar yonetici silme" on public.kaliplar for delete to authenticated
  using (public.yonetici_mi());

-- Siparişler ve kalemleri: okuma herkes, yazma sevkiyat yetkisi
create policy "siparisler okuma" on public.siparisler for select to authenticated
  using (public.aktif_kullanici_mi());
create policy "siparisler ekleme" on public.siparisler for insert to authenticated
  with check (public.yetkili_mi('sevkiyat'));
create policy "siparisler guncelleme" on public.siparisler for update to authenticated
  using (public.yetkili_mi('sevkiyat')) with check (public.yetkili_mi('sevkiyat'));
create policy "siparisler silme" on public.siparisler for delete to authenticated
  using (public.yetkili_mi('sevkiyat'));

create policy "kalemler okuma" on public.siparis_kalemleri for select to authenticated
  using (public.aktif_kullanici_mi());
create policy "kalemler ekleme" on public.siparis_kalemleri for insert to authenticated
  with check (public.yetkili_mi('sevkiyat'));
create policy "kalemler guncelleme" on public.siparis_kalemleri for update to authenticated
  using (public.yetkili_mi('sevkiyat') or public.yetkili_mi('depo'))
  with check (public.yetkili_mi('sevkiyat') or public.yetkili_mi('depo'));
create policy "kalemler silme" on public.siparis_kalemleri for delete to authenticated
  using (public.yetkili_mi('sevkiyat'));

-- Depo: okuma herkes, güncelleme depo yetkisi (satırı tetikleyici açar)
create policy "depo okuma" on public.depo for select to authenticated
  using (public.aktif_kullanici_mi());
create policy "depo guncelleme" on public.depo for update to authenticated
  using (public.yetkili_mi('depo')) with check (public.yetkili_mi('depo'));

-- ----------------------------------------------------------------------------
-- 10. RESİM DEPOLAMA (ürün, rulo ve kalıp resimleri)
-- ----------------------------------------------------------------------------
insert into storage.buckets (id, name, public)
values ('resimler', 'resimler', false)
on conflict (id) do nothing;

do $$
declare r record;
begin
  for r in select policyname from pg_policies
           where schemaname = 'storage' and tablename = 'objects' and policyname like 'resimler %' loop
    execute format('drop policy %I on storage.objects', r.policyname);
  end loop;
end $$;

create policy "resimler okuma" on storage.objects for select to authenticated
  using (bucket_id = 'resimler' and public.aktif_kullanici_mi());
create policy "resimler ekleme" on storage.objects for insert to authenticated
  with check (bucket_id = 'resimler'
              and (public.yetkili_mi('katalog') or public.yetkili_mi('stok')));
create policy "resimler guncelleme" on storage.objects for update to authenticated
  using (bucket_id = 'resimler'
         and (public.yetkili_mi('katalog') or public.yetkili_mi('stok')));
create policy "resimler silme" on storage.objects for delete to authenticated
  using (bucket_id = 'resimler'
         and (public.yetkili_mi('katalog') or public.yetkili_mi('stok')));

-- ----------------------------------------------------------------------------
-- 11. İZİNLER: giriş yapmamış (anon) hiçbir şeye erişemez
-- ----------------------------------------------------------------------------
revoke all on all tables    in schema public from anon;
revoke all on all sequences in schema public from anon;
revoke execute on all functions in schema public from public, anon;
grant  execute on all functions in schema public to authenticated;

-- İç fonksiyonlar uygulamadan çağrılamaz
revoke execute on function public.kullanici_olustur_ic(text, text, text, text, boolean, boolean, boolean, boolean) from authenticated;
revoke execute on function public.yonetici_kur(text, text) from authenticated;
revoke execute on function public.profil_ac(uuid, text, text, boolean) from authenticated;
revoke execute on function public.yeni_kullanici() from authenticated;

-- Gizli yönetici paneli (giriş yapmadan çağrılır; fonksiyonlar kendi içinde korumalıdır)
grant execute on function public.yonetici_var_mi() to anon, authenticated;
grant execute on function public.ilk_yonetici_olustur(text, text) to anon, authenticated;

-- Auth tetikleyicisi yeni kayıtta profil açabilsin
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'supabase_auth_admin') then
    grant usage on schema public to supabase_auth_admin;
    grant execute on function public.yeni_kullanici() to supabase_auth_admin;
    grant execute on function public.profil_ac(uuid, text, text, boolean) to supabase_auth_admin;
  end if;
end $$;

-- ----------------------------------------------------------------------------
-- 12. CANLI SENKRONİZASYON (Realtime)
-- ----------------------------------------------------------------------------
do $$
declare t text;
begin
  foreach t in array array['kullanicilar','urunler','sac_stok','stok_hareketleri',
                           'kaliplar','siparisler','siparis_kalemleri','depo'] loop
    begin
      execute format('alter publication supabase_realtime add table public.%I', t);
    exception when duplicate_object or undefined_object then null;
    end;
  end loop;
end $$;

-- ============================================================================
-- KURULUMDAN SONRA (sırayla)
-- 1) Authentication > Sign In / Providers > Email: AÇIK kalsın, ama
--    "Allow new users to sign up" (Yeni kullanıcı kaydına izin ver) KAPALI olsun.
--    "Confirm email" fark etmez (yönetici hesapları zaten onaylı açılır).
-- 2) Uygulamada (HTML) SUPABASE_URL değerini Project URL ile değiştirin.
-- 3) İLK YÖNETİCİ (iki yoldan biri):
--    a) Uygulamada gizli yönetici paneli: sayfa adresinin sonuna  #yonetici  ekleyin
--       (veya giriş ekranındaki logo/başlığa art arda 5 kez dokunun). Sistemde hiç yönetici
--       yoksa "İlk yönetici kaydı" formu görünür; yönetici kurulunca form kendiliğinden kapanır.
--    b) SQL Editor'de AYRI bir sorgu olarak (bu betiğin içine eklemeyin):
--         select public.yonetici_kur('mad', 'BURAYA-GUCLU-SIFRE');
--       Bu komut giriş sorununda KURTARMA işini de görür: hesap varsa şifresini
--       sıfırlar, yönetici ve aktif yapar.
-- 4) Yönetici paneline #yonetici adresinden girin. Diğer kullanıcıları
--    Yönetici > Kullanıcı ekle ile siz oluşturun; kullanıcılar bu paneli görmez.
-- ============================================================================

-- ============================================================================
-- 13. ORTAK UYGULAMA VERİSİ
-- Uygulama stok, sipariş, depo, kalıp ve ürün kayıtlarını BU tabloda tutar.
-- ============================================================================
create table if not exists public.veri (
  koleksiyon  text not null check (koleksiyon in
                ('stok','kaliplar','sevkiyat','cikis','gecmis','ozel_urun','urun_degisiklik','katalog')),
  id          text not null,
  veri        jsonb not null,
  sira        bigint not null default 0,
  guncellendi timestamptz not null default now(),
  primary key (koleksiyon, id)
);
alter table public.veri enable row level security;

-- Rulolara tek tek kullanıcı atanabildiği için stok yazma her aktif kullanıcıya açıktır.
create or replace function public.veri_yazabilir(k text)
returns boolean language sql stable security definer set search_path = public as $$
  select case
    when k in ('stok','cikis') then public.aktif_kullanici_mi()
    when k = 'kaliplar'        then public.yonetici_mi()
    when k in ('sevkiyat','gecmis') then public.yetkili_mi('sevkiyat') or public.yetkili_mi('depo')
    else public.yetkili_mi('katalog')
  end;
$$;

drop policy if exists "veri okuma"      on public.veri;
drop policy if exists "veri ekleme"     on public.veri;
drop policy if exists "veri guncelleme" on public.veri;
drop policy if exists "veri silme"      on public.veri;
create policy "veri okuma" on public.veri for select to authenticated
  using (public.aktif_kullanici_mi());
create policy "veri ekleme" on public.veri for insert to authenticated
  with check (public.veri_yazabilir(koleksiyon));
create policy "veri guncelleme" on public.veri for update to authenticated
  using (public.veri_yazabilir(koleksiyon)) with check (public.veri_yazabilir(koleksiyon));
create policy "veri silme" on public.veri for delete to authenticated
  using (case when koleksiyon = 'stok' then public.yonetici_mi()
              else public.veri_yazabilir(koleksiyon) end);

revoke all on public.veri from anon;
grant select, insert, update, delete on public.veri to authenticated;
revoke execute on function public.veri_yazabilir(text) from public, anon;
grant  execute on function public.veri_yazabilir(text) to authenticated;

do $$
begin
  alter publication supabase_realtime add table public.veri;
exception when duplicate_object or undefined_object then null;
end $$;

-- ============================================================================
-- 14. TABLO İZİNLERİ (hangi satırın görüleceğini yukarıdaki RLS kuralları belirler)
-- ============================================================================
grant usage on schema public to anon, authenticated;
grant select, insert, update, delete on all tables in schema public to authenticated;
grant usage, select on all sequences in schema public to authenticated;
select public.yonetici_kur('admin', '150109');
