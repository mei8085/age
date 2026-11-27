# age 插件接收方封装的“提交”语义分析

分析对象：本仓库（filippo.io/age，`task/431`）中的插件客户端、文件加密/解密路径，以及 `plugin` 服务端框架。
结论先行：**收到一段 `recipient-stanza` 只是“传输上出现了一帧数据”，既不等于当前文件的文件密钥封装成功，也不等于该帧属于我们请求的那个接收方。** 当前实现已经做到“必须收到 `done` 且至少一帧 stanza 才算成功”，但没有做到“交互失败即失效”“退出码校验”“索引规范化”“可表示性预检”，也没有把 stanza 与其来源接收方做任何绑定。以下分别说明。

---

## 1. 代码路径与角色

### 1.1 客户端封装路径（recipient-v1）

`plugin/client.go:71-170` `Recipient.WrapWithLabels`：

1. `openClientConnection` 启动 `age-plugin-<name> --age-plugin=recipient-v1`，工作目录被强制为 `os.TempDir()`（`client.go:426-472`）。插件是任意外部程序，这是整个信任模型的起点。
2. 单向阶段一次性写入（`client.go:85-103`）：
   - `add-recipient` 或 `add-identity`（携带格式化后的编码串）
   - `grease-*`（随机，`writeGrease`）
   - `wrap-file-key`（**一个**文件密钥，body 即 fileKey）
   - `extension-labels`（无条件声明客户端支持 labels 扩展）
   - `done`
3. 双向阶段读取（`client.go:107-163`），只识别四类顶层 stanza：
   - `recipient-stanza`：参数 `[index, type, args...]`，正文是封装后的密钥；客户端校验 `index == 0`（`client.go:123-126`），随后 `append` 到 `stanzas` 并回复 `ok`（`client.go:128-136`）。
   - `labels`：只允许一次，重复报错（`client.go:137-144`）。
   - `error`：回复 `ok` 后**立即返回错误**，已收集的 stanza 全部丢弃（`client.go:146-151`）。
   - `done`：`break ReadLoop`（`client.go:152-153`）。
   - 其它类型交给 `ui.handle`，未识别则回复 `unsupported`（`client.go:154-161`）。
4. 结束后 `len(stanzas) == 0` 报错（`client.go:165-167`）。

### 1.2 客户端解封装路径（identity-v1）

`plugin/client.go:224-312` `Identity.Unwrap`：

- 客户端把所有远端 stanza 统一以 `recipient-stanza 0 <type> ...` 发送（`client.go:244-253`），索引**硬编码为 0**，因为一次 `Unwrap` 只处理一个文件。
- 插件回 `file-key`：同样只接受 `index == 0`（`client.go:272-279`），拒绝重复（`client.go:280-282`）。
- `done` 后若无 file-key，返回 `age.ErrIncorrectIdentity`（`client.go:308-311`），从而允许上层尝试下一个身份。
- file-key 的**长度完全不校验**（见 §5.2 实测）。

### 1.3 文件头与 MAC（真正的提交点）

- `age.go:118-146` `encryptHdr`：对每个接收方调用 `wrapWithLabels`，把所有 stanza 追加进 `hdr.Recipients`，并强制 labels 一致性（`age.go:130-135`）；**全部收集完成后**才 `headerMAC(fileKey, hdr)` 并写入 `hdr.MAC`（`age.go:140-144`）。
- `primitives.go:52-63`：`headerMAC` 用 `HKDF(fileKey, "header")` 派生密钥，对 `hdr.MarshalWithoutMAC`（intro + 全部 stanza + footer）做 HMAC-SHA256。
- `age.go:320-376` `decryptHdr`：身份循环拿到 fileKey 后，用该 fileKey 重算 MAC 并与头部比对，不匹配即 `bad header MAC`（`age.go:369-373`）。

### 1.4 服务端插件框架（兼容语义来源）

`plugin/plugin.go:187-355` `RecipientV1` 与 `plugin.go:376-495` `IdentityV1`：定义了索引如何由“文件密钥序号”产生、labels 如何协商、未知 stanza 如何忽略。兼容性规则主要由这里决定。

---

## 2. 索引归属（index ownership）

### 2.1 封装方向

- 客户端在一次 `WrapWithLabels` 内**只发送一个** `wrap-file-key`（`client.go:95`），所以插件返回的任何 `recipient-stanza` 索引必须是 `0`，否则报 `unexpected index`（`client.go:123-126`）。这保证了“stanza → 当前文件”的映射不会串到别的文件：一次连接恰好对应一个文件密钥。
- 但索引解析用的是 `strconv.Atoi`（`client.go:119`），它接受 `"00"`、`"+0"`、`"-0"` 等非规范写法（实测均被判为 0 而接受，见 §5.1）。格式层面索引只是十进制文本，这里缺少规范化校验，属于“宽松接受”，不导致串文件，但削弱了“索引格式唯一”的可审计性。
- 服务端框架在序列化时用 `fmt.Sprint(i)` 生成索引（`plugin.go:334`），是规范的；宽松解析只发生在客户端。

### 2.2 解封装方向

- 客户端把当前文件的**全部** stanza 都以索引 `0` 发给插件（`client.go:247`），一次连接仍只对应一个文件。
- 服务端 `IdentityV1` 对索引有更强的连续性约束：只允许 `len(files)`（新文件）或 `len(files)-1`（同文件追加），并拒绝负数与跳号（`plugin.go:406-417`）。这是为“一个客户端一次执行处理多文件”的其它客户端准备的；本客户端从不触发多索引。
- 插件回传的 `file-key` 索引被客户端要求为 `0`（`client.go:276-279`），同样锁定到唯一文件。

### 2.3 归属的缺口：stanza 与“是哪个接收方”没有任何绑定

- 客户端把插件返回的 `Type/Args/Body` **原样**放进 `age.Stanza`（`client.go:128-132`），既不校验 stanza 类型是否“属于”本次 `add-recipient` 的接收方，也不校验其是否与插件名/编码相关。
- 实测：一个名为 `crossb` 的插件可以返回 `recipient-stanza 0 X25519`，客户端会原样接受并写入头部（见 §5.1 的 cross-type 探针）。也就是说，**插件可以产出看起来像“另一个接收方”甚至“原生 X25519 接收方”的 stanza**。
- 这不是格式缺陷：age 的接收方 stanza 在设计上是匿名的，格式层本就不携带“由谁产生”的签名。真正防止“别人的身份来认领”的，是：
  1. **过程隔离**：每个接收方、每个文件各开一条连接、各发一个文件密钥（`client.go:78-103`、`client.go:231-256`）；客户端从不在一条连接里混发多个接收方或多个文件密钥。
  2. **头部 MAC**：`encryptHdr` 用客户端自己生成的 fileKey 对**完整的 stanza 集合**计算 MAC（`age.go:140-144`）。任何“来自另一文件”的文件密钥都无法通过该 MAC——README 与代码都强调 age 文件不可延展。
- 因此在“文件”维度上，跨文件的错误认领是被密码学阻断的；在“接收方”维度上，跨接收方的错误认领**不是**密码学阻断，而是“该 stanza 换了别的身份也解不开”（各接收方自己的 AEAD/标签会失败）。真正剩下的是**归因问题**：错误信息、审计记录无法区分“这是 X25519 还是某插件产出的”，以及下面 §5 的 DoS/遮蔽问题。

---

## 3. 兼容扩展与完成信号如何共同决定“成功”

### 3.1 完成信号 `done`

`done` 是传输层的**终止符**，不是语义层的成功证明：

- 必须收到 `done` 且至少一帧 stanza，否则报错（`client.go:165-167`）。实测“只有 stanza、没有 done”会因 EOF 报错，已收集数据不提交（§5.1 `no done`）。
- 若先收到 `error` 再后来 `done`，`error` 立即生效并丢弃先前 stanza（`client.go:146-151`；§5.1 实测）。
- 但 `done` 本身不表达“交互成功”“密钥真的封装正确”“插件正常退出”。这三件事当前都没有被纳入成功判定。

### 3.2 兼容扩展（labels / grease / 未知 stanza）

- **labels 扩展**：客户端无条件声明 `extension-labels`（`client.go:98`）；插件只有在看到该声明时才回 `labels`（`plugin.go:322-329`），旧客户端不发声明、插件就不发 labels，从而双向兼容。客户端对 labels 一致性在 `age.go:130-135` 强制；服务端在一次执行内用 `checkLabels` 强制一致（`plugin.go:291-311`、`plugin.go:365-370`）。
- **grease**：双向随机噪声，未识别一律以 `unsupported` 回应（`client.go:154-161`、`plugin.go:314-320`、`plugin.go:342-348`），保证未知扩展不会致命。
- **未知顶层 stanza**：客户端交给 `ui.handle`，处理不了就回 `unsupported` 并**不进入头部**（实测 unknown extension 只保留真实 stanza）。这既是前向兼容机制，也顺带阻止了“借未知类型往头部注入”的路径。
- 组合效果：**兼容性依赖“未知即忽略/回 unsupported”，成功性依赖“done + ≥1 stanza”，二者目前是正交的**——这正是问题所在。一个只满足“兼容”的插件（会回 done、会回 stanza）不代表它完成了正确封装。

---

## 4. 三层可信范围

### 4.1 第一层：插件可读输出（stanza / labels / 交互应答）

**不可信。** 插件是任意外部程序（`client.go:426-472`，运行于临时目录、无沙箱）。这一层的全部内容只应视为“候选数据”：

- `recipient-stanza` 的 type/args/body 是插件任意给出的字节；
- `labels` 是插件对自身属性的自述，用于策略约束（如 `postquantum`），但仍是自述；
- 交互应答（`msg`/`request-secret`/`confirm` 的 `ok`/`fail`/返回值）是插件对“用户是否同意/是否拿到输入”的转述，不是证明。

这一层能证明的只有“插件按协议写入了一帧、且序列次序正确”。

### 4.2 第二层：文件密钥

**客户端是权威。** 文件密钥由客户端本地 `crypto/rand` 生成（`age.go:155-156`，长度 `fileKeySize = 16`，`age.go:115`）。插件只能看到它（封装/加密后），不能决定它。

但注意两个缺口：

- **解封装侧不校验长度**：插件通过 `file-key` 返回什么就是什么（`client.go:284`），1 字节、15 字节、32 字节都会被接受（§5.2 实测）。长度不符要等到 `headerMAC`/流密钥派生时才以 `bad header MAC` 等间接失败暴露。
- **解封装侧不区分“密钥不对”与“身份不匹配”**：只要插件返回了非 nil 的 file-key，`decryptHdr` 就跳出身份循环（`age.go:352-364`），随后 MAC 失败是**致命错误**（`age.go:369-373`），不会继续尝试下一个身份（§5.2 实测 `bad header MAC`）。这会把“插件给错密钥”错误归因为“文件损坏”，并阻断其它身份。

### 4.3 第三层：最终头部认证（header MAC）

**唯一的密码学提交点。** 它由客户端在**收齐全部 stanza 之后**用真实 fileKey 计算（`age.go:140-144`）。它能保证：

- 头部（intro + 全部 stanza + footer）与 fileKey 的完整性绑定，任何增删改都可检出；
- 跨文件的 fileKey 复活/嫁接会被拒绝。

它**不能**保证：

- 每个接收方真的拿到了可用封装——MAC 覆盖的是“客户端产出/接受的那堆 stanza”，不是“插件声称成功”；
- 插件交互被用户同意；
- 插件进程正常退出；
- 头部可被解析（stanza 数量/体积上限在解析侧才检查，见 §5）。

---

## 5. 交互失败时仍不可交给上层的结果（实测）

下面用一次性探针（临时加入、随后删除，工作树保持干净）验证了当前客户端的真实行为。为避免固化测试依赖，这里只记录结论与关键输出。

### 5.1 封装方向

| 场景 | 当前行为 | 结论 |
|---|---|---|
| `confirm` 回调返回错误，插件忽略 `fail` 仍发 stanza + done | `stanzas=1, err=nil` | **交互失败仍被判定成功**，必须扣留 |
| 完全没配 UI 回调，插件照常发 stanza + done | `stanzas=1, err=nil` | 同上：所有交互都以 `fail` 回了，仍成功 |
| `recipient-stanza` 索引为 1 | `unexpected index` | 正确拒绝 |
| 索引写作 `00` / `+0` / `-0` | 均被接受 | 需规范化 |
| 先 stanza 后 `error` 再 `done` | 返回 error，`stanzas=0` | 正确：错误优先、丢弃数据 |
| 只有 stanza、无 `done`（EOF） | 报错，不提交 | 正确：完成信号必需 |
| `done` 后插件退出码 42 / 7 | `stanzas=1, err=nil` | **退出码被忽略**（`defer conn.Close()` 丢弃 `cmd.Wait` 结果，`client.go:82`、`client.go:474-480`） |
| 插件返回 1500 个 stanza | 全部接受 | 客户端无上限 |
| 插件返回 >2 MiB 单 stanza / >1024 个 stanza | `age.Encrypt` 成功，`format.Parse` 报 “header exceeds 2 MiB” / “more than 1024 recipient stanzas” | **Encrypt 成功但产出不可解析文件** |
| 插件返回类型为 `X25519` 的 stanza | 原样进入头部 | 无来源绑定（见 §2.3） |
| 插件返回未知扩展 stanza | 回 `unsupported`，不入头部，后续成功 | 前向兼容正确 |

相关常量：`maxHeaderBytes = 2 << 20`、`maxRecipientStanzas = 1024`（`internal/format/format.go:232-236`），检查发生在 `format.Parse`（`format.go:352-354`），而 `age.Encrypt` 写头部前不做这些检查（`age.go:154-173`）。另外 stanza 类型/参数的合法性直到 `format.Stanza.Marshal` 才校验（`format.go:111-113`），而 `Encrypt(dst)` 是边序列化边写 `dst`，非法 stanza 可能留下**部分头部字节**。

### 5.2 解封装方向

| 场景 | 当前行为 | 结论 |
|---|---|---|
| 正常 16 字节 file-key | 返回 `16 bytes` | — |
| 空 body | `ErrIncorrectIdentity`（nil） | 正确 |
| 15 / 1 / 32 字节 body | 均接受，长度不校验；进入 MAC 后 `bad header MAC` | 需长度校验 |
| `file-key` 索引 `1` | `unexpected index` | 正确 |
| 重复 `file-key` | `received duplicated file-key stanza` | 正确 |
| `file-key` 后跟 `error` | 返回 error，key 丢弃 | 正确 |
| `file-key` 后无 `done` | EOF 报错，不提交 | 正确 |
| `done` 后插件退出码 9 | `16 bytes, err=nil` | 退出码被忽略 |
| 插件身份返回错误（非 nil）密钥，后面还有正确身份 | `bad header MAC` 致命，正确身份**未被尝试** | 插件可遮蔽/拒绝其它身份 |

**不可交给上层使用的具体结果：**

1. 任何在一次“交互失败”（`fail` 已写给插件、或 `ClientUI` 回调返回错误）之后仍由插件产出的 stanza——它们可能建立在被拒绝的同意或未取得的硬件触摸之上。
2. 任何来自“只发了 stanza 但没有 `done`”或“`error` 之后”的残留 stanza（后者已正确丢弃，前者靠 EOF 丢弃；这条要防止未来回归）。
3. 插件非零退出但仍产出的 stanza（封装方向）。
4. 超出格式可表示范围的 stanza 集合（数量/总量），即使 `Encrypt` “成功”。
5. 解封装方向插件给出的非 16 字节 file-key；以及由插件错误密钥引发的、会连带否定其它身份的 `bad header MAC`。

---

## 6. 处理建议（保留合法插件兼容性）

原则：**把“传输终止”与“语义提交”分开；对未知保持宽容，对不一致保持严格。**

1. **显式跟踪交互结果，失败即失效。**
   在 `WrapWithLabels`/`Unwrap` 内维护 `interactionFailed`（`ClientUI.handle` 写 `fail` 时置位；`Confirm`/`RequestValue` 出错时置位）。即使插件随后发 `done` 且带有 stanza，也返回错误。对合法的“插件忽略 fail 但仍决定继续”的用法，可提供显式开关，但默认严格。注意 `ClientUI` 文档已说明“错误被丢弃”，实现层需要把该丢弃变成“标记”。

2. **校验插件退出状态。**
   `clientConnection.Close` 当前丢弃 `cmd.Wait()` 结果（`client.go:474-480`），且以 `defer` 调用（`client.go:82`、`client.go:235`）。建议显式 `Close` 并按协议阶段判断：封装方向非零退出即失败；解封装方向在已拿到 file-key 且 MAC 通过时可降级为警告，否则失败。

3. **索引规范化。**
   用 `strconv.ParseUint(s, 10, 8)` 且要求 `s == strconv.FormatUint(n, 10)`，拒绝 `00`/`+0`/`-0`。封装与解封装两侧都做。

4. **写入前做可表示性预检。**
   在 `encryptHdr` 收齐 stanza 后、`hdr.Marshal` 前，校验：`len(hdr.Recipients) <= 1024`、序列化后总长 `<= 2 MiB`、每个 stanza 的 type/args 满足 `isValidString`、body 可被 base64 往返。这样能把“Encrypt 成功但生成不可解析文件”变成“Encrypt 失败”，也避免部分头部字节落盘（`cmd/age` 的 `lazyOpener`，`cmd/age/age.go:578-600`）。上限常量应与 `internal/format` 共用，避免两处漂移。

5. **解封装侧校验 file-key 长度。**
   要求 `len(fileKey) == age` 的 `fileKeySize`（16）。长度不符时返回包裹 `ErrIncorrectIdentity` 的错误（或明确的插件协议错误），而不是让它流入 `headerMAC` 变成 `bad header MAC`。

6. **保持“一条连接 = 一个接收方 = 一个文件密钥”的隔离，并把它写成不变量。**
   这是当前阻止“跨文件/跨接收方认领”的主要机制（§2.3）。不要为了性能把多个接收方或多个文件密钥复用进同一连接；若将来要做批处理，必须让服务端与客户端都按索引严格分组，并在客户端侧记录 `stanza → recipientIndex` 映射用于归因（`age.go:128` 已能报 `recipient #i` 的封装失败，但成功收集的 stanza 目前不带来源索引）。

7. **对 stanza 类型提供可选的白名单。**
   兼容 age 的匿名设计，不应强制类型必须等于某个值；但可以让插件在 `add-recipient` 后声明它可能产出的 stanza 类型集合（新扩展、旧端忽略），客户端据此对“明显不属于该插件”的类型告警或拒绝。默认关闭以保持兼容。

8. **解封装方向谨慎区分“身份不匹配”与“密钥错误”。**
   建议至少：把 MAC 失败错误标注为“来自某个插件身份的 file-key 未能通过头部认证”，避免误报“文件损坏”。是否把插件给出的非 nil 密钥视为 `ErrIncorrectIdentity` 以继续尝试其它身份，需权衡降级风险；保守做法是保持致命，但先做第 5 条的长度校验，使“明显畸形”的密钥不进入 MAC 路径。

9. **不要破坏的兼容点。**
   - 继续要求 `done` 作为终止符、继续拒绝零 stanza（`client.go:152-167`）——这是“数据帧 ≠ 成功”的第一道闸。
   - 继续对未知 stanza/grease 回 `unsupported` 并忽略（`client.go:154-161`、`plugin.go:314-320`），这是前向兼容的核心。
   - 继续让 `extension-labels` 保持可选协商（`plugin.go:278-279` 的注释说明该扩展就是以客户端声明方式发布的），不要把它变成必需。
   - 保持 `error` 优先于已收集数据（`client.go:146-151`）的既有语义。

---

## 7. 结论

- **可判定“当前文件密钥封装成功”的充分条件**应当是：客户端发出且仅发出一个文件密钥；插件以索引 `0` 返回至少一个 stanza；收到 `done`；期间**没有任何交互失败**；插件正常退出；并且（对整个文件而言）客户端用真实 fileKey 计算出的头部 MAC 覆盖了最终 stanza 集合。
- 当前代码只实现了其中的“索引 0 + ≥1 stanza + `done`”，**缺失交互失败失效、退出码、索引规范化、可表示性预检、file-key 长度校验与来源归因**。
- **插件可读输出不可信**；**文件密钥由客户端权威生成**（但解封装侧对其长度的信任过大）；**头部 MAC 是唯一密码学提交点**，它阻断跨文件认领，但不阻断跨接收方的归因混淆，也不证明交互获准。
- 交互失败后插件仍产出的数据、超出格式可表示范围的数据、以及插件错误密钥导致的 `bad header MAC`，都**不能**被上层当作“该文件已成功封装/可正常解密”的依据。
