# 短信和邮件发送

凭据通过 AUTH 进程的环境变量配置；不要提交 `.env` 或真实密钥。
Compose 的 `auth` 服务已透传下列配置。Kubernetes 将相同非敏感项放入 ConfigMap，
密码、令牌和密钥放入 Secret。`worker-send` 通过内部 HTTP 转发给 AUTH，不持有网关凭据；
它需要 `LKM_AUTH_HTTP_URL`、`LKM_AUTH_HTTP_TOKEN`，发送转发超时配置为 120 秒。

`LKM_EMAIL_PROVIDER=auto` 在测试中使用 console，其他环境使用 SMTP。
也可以显式选择 `smtp`。`console` 仅允许测试环境。

| 邮件变量 | 说明 |
| --- | --- |
| `LKM_SMTP_HOST` / `LKM_SMTP_PORT` | SMTP 主机和端口，默认端口 587 |
| `LKM_SMTP_FROM` | 发件人，例如 `LKM <noreply@example.com>` |
| `LKM_SMTP_USERNAME` / `LKM_SMTP_PASSWORD` | 登录凭据；用户名留空表示不登录 |
| `LKM_SMTP_SECURITY` | `starttls`（默认）、`ssl`（通常配合 465）、`plain`（内网邮件中继） |
| `LKM_SMTP_TIMEOUT_S` | 单次 SMTP 网络操作超时，默认 10 秒 |

支持验证码、魔法登录链接和安全提醒，失败抛异常以便发送 worker 重试。

短信通过 `LKM_SMS_PROVIDER` 选择 `http`、`aliyun`、`tencent`。
`auto` 在测试使用 console，其他环境使用 HTTP 网关。`LKM_SMS_HTTP_TIMEOUT_S`
为各短信提供商请求超时（默认 10 秒）。

- **HTTP**：设置 `LKM_SMS_HTTP_URL`、`LKM_SMS_HTTP_TOKEN`。
  网关接受带 `Authorization: Bearer <token>` 的 POST JSON：
  验证码为 `{"phone":"+8613800000000","kind":"code","code":"123456"}`；
  提醒为 `{"phone":"+8613800000000","kind":"alert","message":"..."}`。
  成功返回 204 或 2xx JSON `{"success":true}`；非 2xx、业务失败或畸形响应均抛错。
  请求不跟随重定向。
- **阿里云**：设置 `LKM_SMS_ALIYUN_ACCESS_KEY_ID`、`LKM_SMS_ALIYUN_ACCESS_KEY_SECRET`、
  `LKM_SMS_ALIYUN_SIGN_NAME`、`LKM_SMS_ALIYUN_CODE_TEMPLATE`。
  提醒另设 `LKM_SMS_ALIYUN_ALERT_TEMPLATE`。
  模板变量名由 `LKM_SMS_ALIYUN_CODE_PARAM`（默认 `code`）及
  `LKM_SMS_ALIYUN_ALERT_PARAM`（默认 `message`）指定。
  使用 SendSms 2017-05-25、ACS3 签名，模板参数放 POST 表单中。
- **腾讯云**：设置 `LKM_SMS_TENCENT_SECRET_ID`、`LKM_SMS_TENCENT_SECRET_KEY`、
  `LKM_SMS_TENCENT_APP_ID`、`LKM_SMS_TENCENT_SIGN_NAME`、`LKM_SMS_TENCENT_CODE_TEMPLATE`。
  提醒另设 `LKM_SMS_TENCENT_ALERT_TEMPLATE`。
  `LKM_SMS_TENCENT_REGION` 默认 `ap-guangzhou`。
  使用 SendSms 2021-01-11、TC3 签名，模板接受一个变量（验证码或提醒正文）。

云短信模板及签名必须先通过服务商审核；服务商返回成功表示受理，实际送达以服务商回执为准。
本仓库测试使用 MockTransport 和模拟 SMTP，不会发送真实短信或邮件。

API 参考：[阿里云签名 V3](https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature)、
[腾讯云 SendSms](https://cloud.tencent.com/document/api/382/55981)、
[腾讯云签名 V3](https://cloud.tencent.com/document/product/382/38768)。
