# Admin 控制台

> [!NOTE]
> 需要配置 `ADMIN_PASSWORDS` 或者 `ADMIN_USER_ROLE` 才可以访问 admin 控制台
> admin 角色配置, 如果用户角色等于 ADMIN_USER_ROLE 则可以访问 admin 控制台

部署前端应用之后，点击 左上角 logo 5 次 或者访问 `/admin` 路径即可进入管理控制台。

需要在后端配置 `ADMIN_PASSWORDS` 或者当前用户角色为 `ADMIN_USER_ROLE`, 则不允许访问控制台。

> [!WARNING]
> - `ADMIN_PASSWORDS` 中少于 8 个字符的密码会被忽略(示例配置中的密码均不可用)
> - 同一 IP 15 分钟内管理员密码错误 5 次后, 该 IP 的管理员密码登录会被锁定 15 分钟
> - 查看/生成邮箱凭证、新建邮箱、重置邮箱或用户密码、修改用户角色、绑定地址到用户、查看/修改 OAuth2 设置, 需要以 `ADMIN_USER_ROLE` 角色的用户登录, 仅提供管理员密码不够

![admin](/feature/admin.png)

## 如果你的网站只可私人访问，可通过此禁用检查

`DISABLE_ADMIN_PASSWORD_CHECK = true`
