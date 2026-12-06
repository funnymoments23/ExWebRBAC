# Postman collection — T01–T24

Bộ kiểm thử backend theo mục IV.1 của đặc tả (24 test case) cộng 8 request setup.

## File

- `IT4409-RBAC.postman_collection.json` — 2 folder: `00 · Setup` và `T01–T24`.
- `IT4409-RBAC.postman_environment.json` — biến `baseUrl` (mặc định `http://localhost:3001/api/v1`).

## Chuẩn bị

```bash
cd backend
npm install
npm run seed      # dữ liệu sạch: 5 user, 5 role, 10 quyền
npm start         # http://localhost:3001
```

## Chạy

### Postman UI

1. Import cả 2 file JSON.
2. Chọn environment **IT4409 RBAC · Local**.
3. Mở collection → **Run** → chạy **theo thứ tự**:
   - folder `00 · Setup` trước — đăng nhập 4 tài khoản và nạp `roleId` vào biến collection;
   - sau đó folder `T01–T24`.

### CLI (newman)

```bash
npm run test:api
# tương đương:
npx --yes newman run postman/IT4409-RBAC.postman_collection.json \
  -e postman/IT4409-RBAC.postman_environment.json
```

## Kết quả mong đợi

38 request (8 setup + 30 request cho 24 test case, do T13/T15/T17 tách thành nhiều bước), **0 fail**.

| Case | Request | Token | Kỳ vọng |
|---|---|---|---|
| T01 | `GET /users` | — | 401 `UNAUTHENTICATED` |
| T02 | `GET /users` | member | 403 `FORBIDDEN` |
| T03 | `GET /users?page=2&limit=3&sort=fullName` | auditor | 200, `meta` đúng |
| T04 | `GET /users?q=nguy&status=active` | auditor | 200, chỉ bản ghi khớp |
| T05 | `GET /users?limit=500` | auditor | 400 `INVALID_QUERY_PARAMETER` |
| T06 | `POST /users` hợp lệ | user-manager | 201, `Location`, role `member` |
| T07 | `POST /users` trùng email | user-manager | 409 `EMAIL_ALREADY_EXISTS` |
| T08 | `POST /users` mật khẩu `123` | user-manager | 400, issue `WEAK_PASSWORD` |
| T09 | `POST /users` kèm `roleIds: [super-admin]` | user-manager | 403 `PRIVILEGE_ESCALATION` |
| T10 | `PATCH /users/:id` đổi `phone` | user-manager | 200, trường khác giữ nguyên |
| T11 | `PATCH /users/:id` gửi `roles` | user-manager | 400 `FIELD_NOT_ALLOWED` |
| T12 | `PATCH /users/<chính mình>` `status=locked` | user-manager | 403 `SELF_ACTION_FORBIDDEN` |
| T13 | `PUT /users/:id/roles/<auditor>` ×2 | user-manager | 204, 204, không nhân đôi |
| T14 | `PUT /users/:id/roles/<super-admin>` | user-manager | 403 `PRIVILEGE_ESCALATION` |
| T15 | Gỡ `user-manager` của A (super-admin), A gọi lại `GET /users` | A | 403 ngay lập tức (BR-07) |
| T16 | `DELETE /users/:id` | user-manager | 403 `FORBIDDEN` |
| T17 | `DELETE /users/:id` | super-admin | 204; GET → 404; login → 401 |
| T18 | `GET /users/abc` | super-admin | 404 `USER_NOT_FOUND` |
| T19 | `POST /roles` mã trùng | super-admin | 409 `ROLE_CODE_EXISTS` |
| T20 | `PUT /roles/<member>/permissions` | super-admin | 409 `SYSTEM_ROLE_PROTECTED` |
| T21 | `DELETE /roles/<role đang dùng>` | super-admin | 409 `ROLE_IN_USE` |
| T22 | `PUT /roles/:id/permissions` có `users:fly` | super-admin | 400 `PERMISSION_NOT_FOUND` |
| T23 | `GET /users` + header `X-User-Role: admin` | member | vẫn 403 (BR-09) |
| T24 | `POST /users` body JSON hỏng | user-manager | 400 `MALFORMED_JSON` |

## Ghi chú

- **Phải chạy folder Setup trước**: collection dùng biến `{{suToken}}`, `{{mgrToken}}`, `{{roleMember}}`… do Setup sinh ra.
- T06 sinh email tạm theo `Date.now()` nên **chạy lại collection không cần seed lại**; T17 xoá user tạm và T15 khôi phục role cho manager.
- Dữ liệu test là dữ liệu thật trong MongoDB: sau khi chạy nên `npm run seed` để trả về trạng thái ban đầu.
- T21 dùng role `tro-giang` (đang gán cho Nguyễn Trí Linh) để kiểm tra `ROLE_IN_USE`.
