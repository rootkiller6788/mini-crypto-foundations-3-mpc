# Mini-Crypto-Foundations-III：安全多方计算

**研究生级安全多方计算（MPC），从零依赖 C 语言实现，覆盖完整技术栈：从 Shamir 秘密共享和不经意传输，到姚氏混淆电路、GMW/BGW 通用协议、诚实/不诚实多数二分法、隐蔽安全、可验证秘密共享，以及通用可组合性。**

- **教材**：Goldreich《密码学基础》卷二 · Cramer-Damgård-Nielsen《安全多方计算与秘密共享》 · Hazay-Lindell《高效安全两方计算协议》
- **对标课程**：MIT 6.876 高级密码学 · Stanford CS355 密码学专题（MPC）

## 子模块

| 子模块 | 主题 | 对标课程 |
|---|---|---|
| [mini-secret-sharing-shamir](mini-secret-sharing-shamir/) | Shamir 门限秘密共享（GF(p) 上）、Lagrange 插值、份额生成与重建、适用于 MPC 的加法同态份额 | MIT 6.876 · Stanford CS355 |
| [mini-oblivious-transfer-rabin](mini-oblivious-transfer-rabin/) | 不经意传输（Rabin 1981, EGL 1985）、1-out-of-2 OT、OT 扩展（IKNP）、作为两方和多方 MPC 的原子构造块 | MIT 6.876 · Stanford CS355 |
| [mini-garbled-circuits-yao](mini-garbled-circuits-yao/) | 姚期智混淆电路协议（1982/1986）、布尔电路 DAG 表示、门混淆、求值者/混淆者角色、点置换优化 | MIT 6.876 · Stanford CS355 |
| [mini-gmw-bgw-ccd-protocols](mini-gmw-bgw-ccd-protocols/) | GMW 协议（布尔电路，STOC 1987）、BGW 协议（算术电路，STOC 1988）、CCD 编译器（半诚实→恶意，STOC 2007）、基于秘密共享的 MPC | MIT 6.876 · Stanford CS355 |
| [mini-honest-majority-vs-dishonest](mini-honest-majority-vs-dishonest/) | 诚实多数 MPC（BGW、CCD，t < n/2 或 t < n/3 的信息论安全）、不诚实多数 MPC（GMW、基于 Yao，计算安全） | MIT 6.876 · Stanford CS355 |
| [mini-mpc-with-covert-security](mini-mpc-with-covert-security/) | 隐蔽安全模型（Aumann-Lindell, TCC 2007）、基于威慑的安全性及显式检测概率 ε、用于隐蔽安全 MPC 的密码学承诺方案 | MIT 6.876 · Stanford CS355 |
| [mini-verifiable-secret-sharing](mini-verifiable-secret-sharing/) | 可验证秘密共享（VSS）、Feldman VSS（GF(p) 上）、Pedersen 承诺、基于承诺的可验证性、在零知识证明和拍卖协议中的应用 | MIT 6.876 · Stanford CS355 |
| [mini-universal-composability](mini-universal-composability/) | 通用可组合（UC）框架（Canetti 2001/2020）、理想功能 F、UC-仿真、混合模型、通用组合定理、CRS 模型 | MIT 6.876 · Stanford CS355 |

## 设计哲学

1. **零依赖 C 语言** — 每个协议均以 C99/C11 实现，仅依赖 `libc` 和 `libm`。无外部密码库、无 OpenSSL、无 GMP。有限域算术、伪随机生成和密码原语全部从零构建。

2. **数学严谨性** — 每个模块形式化 L1 定义（数据结构、协议角色、安全参数）、L3 数学结构（GF(p) 算术、多项式环操作、电路 DAG 拓扑）、L4 基本定理（Shamir 正确性、OT 安全定义、UC 组合定理）以及 L5 算法方法（混淆、份额重建、承诺/打开）。

3. **渐进复杂度** — 模块排列反映 MPC 理论的依赖链条：秘密共享（Shamir）→ 不经意传输（Rabin）→ 两方计算（Yao）→ 通用多方（GMW、BGW）→ 安全模型（诚实/不诚实多数、隐蔽安全）→ 高级验证（VSS）→ 模块化设计（UC）。每个子模块均建立在前序模块的定义之上。

4. **可执行验证** — 每个子模块均以 `make` 编译，以 `make test` 验证正确性。性能基准测试衡量协议开销、通信复杂度和计算代价。无死代码；每个实现均可测试、可运行。

## 构建

```bash
cd mini-secret-sharing-shamir && make && make test
cd ../mini-oblivious-transfer-rabin && make && make test
cd ../mini-garbled-circuits-yao && make && make test
cd ../mini-gmw-bgw-ccd-protocols && make && make test
cd ../mini-honest-majority-vs-dishonest && make && make test
cd ../mini-mpc-with-covert-security && make && make test
cd ../mini-verifiable-secret-sharing && make && make test
cd ../mini-universal-composability && make && make test
```

## 项目结构

```
mini-crypto-foundations-3-mpc/
├── mini-secret-sharing-shamir/       # Shamir 门限秘密共享（GF(p) 上），Lagrange 插值
├── mini-oblivious-transfer-rabin/    # 不经意传输（Rabin 1981），EGL，IKNP OT 扩展
├── mini-garbled-circuits-yao/        # 姚氏混淆电路，布尔电路 DAG，点置换优化
├── mini-gmw-bgw-ccd-protocols/       # GMW 布尔协议，BGW 算术协议，CCD 半诚实→恶意编译器
├── mini-honest-majority-vs-dishonest/ # t < n/2 诚实多数 vs 计算性不诚实多数
├── mini-mpc-with-covert-security/    # 隐蔽安全模型，检测概率 ε，基于威慑的 MPC
├── mini-verifiable-secret-sharing/   # Feldman VSS，Pedersen 承诺，基于承诺的可验证性
└── mini-universal-composability/     # UC 框架，理想功能，混合模型，组合定理
```

## 许可证

MIT
