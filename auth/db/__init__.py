"""AUTH 独立库的 DB 基建：ORM 基座、会话/引擎工厂、schema 初始化。

拆库后业务库与 auth 库各有一条建库链（``auth.db.init`` 负责 auth 库；业务库链由
LKM-service 侧持有），本子包持有 auth 侧全部库级物，业务库侧不得反向引用。

本子包合并了原 ``core/db/`` 的通用 DB 基建（ORM 基座、outbox、迁移锁、仓储基类等），
本仓不再依赖独立的 ``core`` 包。
"""
