# auth_passkey

Plugin xác thực bằng passkey/WebAuthn cho Moodle.

Plugin này cho phép user đủ điều kiện:

- đăng nhập bằng passkey ở trang login
- thêm và quản lý passkey của chính mình
- nhận prompt gợi ý tạo passkey sau khi đăng nhập bằng mật khẩu
- được giữ đăng nhập trên thiết bị hiện tại bằng remember-cookie an toàn

## Phạm vi hỗ trợ hiện tại

Hiện tại plugin chỉ áp dụng cho user:

- có `auth = manual`
- không phải guest
- không bị `deleted`
- không bị `suspended`
- có capability `auth/passkey:manageownpasskeys`

Logic kiểm tra nằm trong `auth/passkey/classes/helper.php`.

## Chức năng chính

### 1. Đăng nhập bằng passkey

Tại trang `/login/index.php`, plugin thêm nút:

- `Sign in with a passkey`

Flow hoạt động:

1. frontend gọi `begin_login` tới `/auth/passkey/ajax.php`
2. browser chạy `navigator.credentials.get(...)`
3. kết quả được submit lại về login form với `auth_passkey_action=finish_login`
4. backend verify assertion và hoàn tất login theo flow chuẩn của Moodle

Các file chính:

- `auth/passkey/auth.php`
- `auth/passkey/ajax.php`
- `auth/passkey/classes/webauthn_manager.php`
- `auth/passkey/amd/src/login.js`

### 2. Quản lý passkey

User có thể quản lý passkey tại:

- `/auth/passkey/manage.php`
- hoặc từ `User preferences` -> `Manage passkeys`

Tại trang này user có thể:

- nhập tên cho passkey
- tạo passkey mới
- xem danh sách passkey đã lưu
- revoke passkey không còn tin cậy

Các file chính:

- `auth/passkey/manage.php`
- `auth/passkey/lib.php`
- `auth/passkey/amd/src/register.js`
- `auth/passkey/classes/credential_repository.php`

### 3. Prompt gợi ý tạo passkey

Nếu user đăng nhập thành công bằng mật khẩu và chưa có passkey nào, plugin sẽ gợi ý tạo passkey ở request HTML kế tiếp.

Prompt gồm:

- tiêu đề `Use a passkey next time`
- mô tả ngắn
- nút `Create a passkey`
- nút `Maybe later`

Prompt hiện ở đầu `body` và có fallback ở footer để giảm lỗi do layout/theme.

Các file chính:

- `auth/passkey/classes/hook_callbacks.php`
- `auth/passkey/classes/helper.php`

### 4. Remember login

Plugin có cơ chế giữ đăng nhập kiểu “remember this device”.

Cách hoạt động:

- sau login thành công, plugin tạo token remember-login và lưu cookie an toàn ở trình duyệt
- server chỉ lưu `selector` và `token hash`, không lưu token thô
- nếu session thường hết hạn nhưng remember-cookie còn hiệu lực, plugin tự đăng nhập lại user
- khi logout, token của thiết bị hiện tại bị xóa

Các file chính:

- `auth/passkey/classes/remember_login_manager.php`
- `auth/passkey/auth.php`
- `auth/passkey/db/upgrade.php`

## Cấu hình plugin

Trong phần quản trị plugin hiện có các setting:

- `User verification`
  Điều khiển mức yêu cầu sinh trắc học/PIN từ authenticator
- `Prompt cooldown (days)`
  Số ngày hoãn nhắc lại sau khi user bấm `Maybe later`
- `Keep users signed in`
  Bật/tắt remember login
- `Remember-login lifetime (days)`
  Số ngày remember-cookie còn hiệu lực

File cấu hình:

- `auth/passkey/settings.php`

## Database

Plugin hiện dùng 2 bảng chính:

- `auth_passkey_credentials`
  Lưu credential passkey của user
- `auth_passkey_remember_tokens`
  Lưu token remember-login theo thiết bị

Schema nằm tại:

- `auth/passkey/db/install.xml`
- `auth/passkey/db/upgrade.php`

## AJAX endpoints

Endpoint chung:

- `/auth/passkey/ajax.php`

Các action hiện có:

- `begin_login`
- `begin_registration`
- `finish_registration`
- `dismiss_prompt`

## Quyền hạn

Capability chính:

- `auth/passkey:manageownpasskeys`

Định nghĩa tại:

- `auth/passkey/db/access.php`

## File quan trọng

- `auth/passkey/auth.php`
  Điểm vào chính của auth plugin
- `auth/passkey/ajax.php`
  AJAX endpoint cho login/register
- `auth/passkey/manage.php`
  Trang quản lý passkey của user
- `auth/passkey/classes/webauthn_manager.php`
  Điều phối WebAuthn login/register
- `auth/passkey/classes/credential_repository.php`
  Truy cập dữ liệu credential
- `auth/passkey/classes/challenge_manager.php`
  Lưu challenge trong session
- `auth/passkey/classes/remember_login_manager.php`
  Xử lý remember-cookie
- `auth/passkey/amd/src/login.js`
  Frontend login bằng passkey
- `auth/passkey/amd/src/register.js`
  Frontend đăng ký passkey

## Build frontend

Khi sửa file trong `amd/src`, cần build lại AMD:

```bash
npx grunt amd --root=auth/passkey
```

Sau đó nên purge cache:

```bash
php admin/cli/purge_caches.php
```

## Upgrade plugin

Nếu có thay đổi DB hoặc `version.php`, chạy:

```bash
php admin/cli/upgrade.php --non-interactive
```

## Lưu ý kỹ thuật

- WebAuthn cần secure context, nên nên test bằng `https://...` hoặc `localhost`
- Nếu giao diện login dùng theme custom, tránh render nhiều form đăng nhập trùng `id`
- Nếu sửa JS login/register mà không thấy thay đổi, nguyên nhân thường là:
  - chưa build AMD
  - chưa purge cache
  - browser đang cache asset cũ

## Phiên bản hiện tại

- Component: `auth_passkey`
- Release: `0.2.0`
- Version: `2026042000`

## Ghi chú

Plugin này hiện được phát triển theo nhu cầu riêng của dự án, không phải plugin phát hành chính thức từ Moodle upstream.
