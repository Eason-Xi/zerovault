# ZeroVault Android

Android 原生密码库。最低 Android 8.0（API 26），目标和编译版本为 API 35。默认服务端预填 `https://zerovault.aiwfg.cc`。登录、注册和恢复都可填写自己的服务地址，注册请求支持可选的 `registration_code` 字段。

## 本机准备

安装 JDK 17、Gradle 8.9、Android SDK Command-line Tools 和 Rust stable。让 `JAVA_HOME` 指向 JDK 17，`ANDROID_HOME` 指向 Android SDK，并让 `sdkmanager`、`adb` 和 `gradle` 可从 PATH 调用。在 Android Studio 中也可用 SDK Manager 安装相同版本的组件。

在仓库根目录执行以下命令。首次安装 SDK 时，先通过 `sdkmanager --licenses` 阅读并接受所需许可。

```sh
sdkmanager "platforms;android-35" "build-tools;35.0.0" "platform-tools" "ndk;27.2.12479018"
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk --version 4.1.2 --locked

apps/android/scripts/build-rust-android.sh
gradle -p apps/android --no-daemon :app:assembleDebug
adb install -r apps/android/app/build/outputs/apk/debug/app-debug.apk
```

脚本从 Android SDK 查找固定版 NDK，也可通过 `ANDROID_NDK_HOME` 指向已安装的 NDK。它会输出 `arm64-v8a`、`armeabi-v7a`、`x86_64` 三个 ABI 的 JNI 动态库。Gradle 打包前检查三个文件。

如需优化版 APK，先执行 `gradle -p apps/android --no-daemon :app:assembleRelease`，再用自己的发行密钥签名。签名前请将输出目录放在项目的忽略路径内。

```sh
"$ANDROID_HOME/build-tools/35.0.0/zipalign" -f -P 16 4 \
  apps/android/app/build/outputs/apk/release/app-release-unsigned.apk \
  apps/android/app/build/outputs/apk/release/app-release-aligned.apk
"$ANDROID_HOME/build-tools/35.0.0/apksigner" sign --ks /path/to/your-release.jks \
  --out apps/android/app/build/outputs/apk/release/app-release.apk \
  apps/android/app/build/outputs/apk/release/app-release-aligned.apk
"$ANDROID_HOME/build-tools/35.0.0/apksigner" verify apps/android/app/build/outputs/apk/release/app-release.apk
adb install -r apps/android/app/build/outputs/apk/release/app-release.apk
```

## 使用系统自动填充

1. 登录 ZeroVault，在「设置 → 本机安全」选择「选择系统自动填充服务」，选择 ZeroVault。
2. 也可从手机的「系统设置 → 密码与自动填充」选择 ZeroVault。厂商菜单名称可能不同。
3. 网页条目填写对应 HTTPS URL。原生应用条目填写 `androidapp://<完整包名>`，大小写须与包名一致。
4. 在登录框打开自动填充建议。锁屏后，建议会先要求用主密码、已配置的 PIN 或系统强生物识别解锁。解锁后选择一条当前目标匹配的凭据。
5. 提交新的登录表单时，若系统显示保存提示，选择保存，再在 ZeroVault 中创建新条目或更新对应条目。

API 30+ 且键盘支持内联建议时，建议可出现在键盘上方。其他情况使用系统下拉。网页必须由受信任的已知浏览器提供明确域名与协议。侧载、无法确认安装来源的浏览器及普通应用内 WebView 会被拒绝。系统无法提供网页协议的 Android 8.0／8.1 仍可用于原生 App 自动填充。

## 测试

以下测试仅使用本机 Rust 动态库、合成夹具和本地 MockWebServer。执行 JVM 测试需要 SDK 35 与 JDK 17，JNI 测试读取 `rust/target/debug` 下的主机库，因此请先运行 `cargo build`。

```sh
cargo clippy --manifest-path apps/android/rust/Cargo.toml --locked --all-targets -- -D warnings
cargo test --manifest-path apps/android/rust/Cargo.toml --locked
cargo build --manifest-path apps/android/rust/Cargo.toml --locked
gradle -p apps/android --no-daemon :app:testDebugUnitTest
```

## 通过 GitHub Actions 生成安装包

待仓库维护者在合并阶段启用模板后，Actions 会构建三个 ABI、运行 Rust 与 Kotlin 测试、打包并验证 APK。维护者在仓库根目录执行以下命令，并按项目现有流程提交和推送 workflow。

```sh
mkdir -p .github/workflows
cp apps/android/ci/android-build.yml .github/workflows/android-build.yml
```

在 GitHub 的「Actions → Android 构建 → Run workflow」手动运行。通过 GitHub CLI 可运行并下载：

```sh
gh workflow run android-build.yml --ref main
gh run list --workflow android-build.yml
gh run watch <运行编号> --exit-status
gh run download <运行编号> -n ZeroVault-Android-APK -D apps/android/build/ci-apks
adb install -r apps/android/build/ci-apks/ZeroVault-debug.apk
```

同一 artifact 也包含 `ZeroVault-release-ci.apk`。CI 优化版使用每次运行新建的测试签名，适合试装。持续升级需使用同一发布签名。

## 目录与安全边界

| 路径 | 职责 |
| --- | --- |
| `rust/` | 独立 Cargo 工作区，复用 `zv-core` 并锁定依赖，暴露注册、登录、改密、恢复、TOTP、生成、审计、PSL 匹配及导入导出。CSV 导出涵盖登录凭据和安全笔记 |
| `app/src/main/java/cc/aiwfg/zerovault/crypto/` | Kotlin `CryptoEngine` 与 JNI 实现 |
| `network/` | REST、刷新令牌单飞轮换、WebSocket 首帧认证和撤销处理 |
| `storage/` | SQLite 密文缓存、离线提交队列、游标分页和冲突版本 |
| `security/` | Keystore、PIN 封装、应用锁定、敏感剪贴板与防截屏 |
| `autofill/` | 系统服务、视图解析、来源校验、认证和保存活动 |
| `ui/` | 中文深浅主题、账户、六类记录、TOTP、生成、审计与设置 |
| `scripts/`、`ci/` | Android 本机构建脚本及 CI 模板 |

- 数据库仅保存密文信封、同步元信息和账号元信息。会话令牌使用 Android Keystore 密钥加密保存。锁定会擦除会话托管器中的密钥字节。JNI 附近的 Rust 缓冲区会零化，JVM 的不可变字符串依赖垃圾回收。
- 生物识别每次通过系统 `CryptoObject` 授权封装或解封，要求强生物识别。新增生物识别后由 Keystore 使旧密钥失效。
- PIN 采用 Rust 的生产 Argon2id 策略，以账户和设备绑定封装数据。Android Keystore 额外保护该封装。失败次数在校验前同步写入，连续 5 次失败清除封装与相应 Keystore 密钥，重新解锁需主密码。
- 网页凭据应用 Mozilla PSL 和协议校验，HTTPS 规则不会填入 HTTP 页面。原生包名精确匹配。锁屏时使用认证数据集占位，认证后仅返回所选匹配条目；待保存密码仅经由短时进程内状态交接。
- 开启 `FLAG_SECURE` 保护应用与认证界面。Android 13+ 标记敏感剪贴板并按摘要尝试定时清除。部分 Android 版本在应用无焦点时会限制读取剪贴板。
- WebSocket 只发送首帧 JSON 认证，收到 `4003` 或 REST 刷新令牌重放错误后终止会话。离线更改保留在密文队列，远端同步冲突需要用户选择保留的版本。
