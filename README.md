# Nightly Build

- **Version:** `v13.5.4.3`
- **VersionCode:** `599`
- **Commit:** [`953efa3`](https://github.com/XiaoTong6666/Sui/commit/953efa3f192f012aafcedeec25c37a4a0daa008f)
- **Build time:** `1m 59s`
- **SHA256:** `ea5a7c45255d2447353e55c2ec3c2ddd020bbd3ef6f9ae86d6fa59fc9c315687`

## Message

```text
fix(database): preserve files when recovery fails, Meow

Stop recovery when quarantine or database closure fails. Restore earlier moves on partial quarantine failure and use a non-deleting corruption handler across supported Android versions.

```
