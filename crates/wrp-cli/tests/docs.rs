//! 文档断言的可执行检查。
//!
//! ## 为什么把这个放在测试里
//!
//! 两轮审查各抓出一批「文档写着的事实已经不成立」的条目：ADR-016 明写
//! 「`RegionRuntime` 不接入 World」而它早就接上了；偏差清单里六条「未实装」
//! 全部已实装；实现册开头还写着「尚未写一行代码」，下面躺着两万行。
//!
//! 这些都不是笔误，是**结构性的**：文档是 append-only 的，功能是往前走的，
//! 两者只会越差越远。靠每轮人工 grep 只能买到一轮的干净。
//!
//! 所以把能在文本上判定的规则变成断言。**判不了的不要假装能判**——
//! 比如「这条边界描述是否仍然准确」，机器读不懂语义，就不写进来。
//!
//! ## 规则与理由
//!
//! | 检查 | 抓什么 |
//! |---|---|
//! | ADR 状态完整 | 新增 ADR 忘了写 `**状态**`（ADR-016 就是漏的） |
//! | ADR 编号连续 | 删/重编号留下的空洞 |
//! | ADR 引用可解析 | 引用了不存在的 ADR（写错编号或删了没改引用） |
//! | ADR 内不写测试计数 | 计数每轮过期；ADR 是决策记录不是报表 |
//! | 全局只有一处计数 | 同一个数写在两处，就多一处会错的地方 |
//! | 组件矩阵 ↔ 磁盘 | 新 crate 没进矩阵，或矩阵里留着已删的 crate |
//! | 测试编号连续 | T-NN 跳号、重复 |
//! | 范围短语与实际一致 | §9 写「T-01..T-35」而实际已到 T-42；**两种分隔符都认**（`..` 与 en dash） |
//! | 声明的 trait 真实存在 | 文档写了 `pub trait Network`，源码里根本没有（§4 曾一次声明 7 个，实际只有 1 个） |
//! | 章节编号不重复 | 编辑残留：`## 11. 实现红线` 后面跟着被截断的 `## 10. 实现红线` |
//! | T 编号 ↔ 测试函数互相覆盖 | 矩阵列了 T-29 但没有 `fn t29_`；或反过来 |
//!
//! ## 每条检查都有负样本
//!
//! 只写正样本（真实文档通过）是不够的：一个永远返回 `Ok` 的检查器也「通过」。
//! 所以每条检查都配一个合成坏样本，断言它**必须报错**。

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

// ---------------------------------------------------------------- 纯函数

/// 按 `### ADR-NNN` 切块。块体到下一个 `### ` 或 `## ` 为止。
fn adr_blocks(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut body = String::new();

    fn flush(
        current: &mut Option<String>,
        body: &mut String,
        out: &mut BTreeMap<String, String>,
    ) {
        if let Some(id) = current.take() {
            out.insert(id, std::mem::take(body));
        }
    }

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("### ADR-") {
            flush(&mut current, &mut body, &mut out);
            let id = rest.split_whitespace().next().unwrap_or("").trim();
            current = Some(format!("ADR-{id}"));
        } else if line.starts_with("## ") || line.starts_with("### ") {
            flush(&mut current, &mut body, &mut out);
        } else if current.is_some() {
            body.push_str(line);
            body.push('\n');
        }
    }
    flush(&mut current, &mut body, &mut out);
    out
}

/// 扫描文本里所有 `ADR-NNN` 引用。
fn adr_refs(text: &str) -> BTreeSet<String> {
    let bytes = text.as_bytes();
    let mut out = BTreeSet::new();
    let mut i = 0;
    while i + 7 <= bytes.len() {
        if &bytes[i..i + 4] == b"ADR-" {
            // 命中 ASCII，因此 i+4 一定是字符边界。
            let digits: String = text[i + 4..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .take(3)
                .collect();
            if digits.len() == 3 {
                out.insert(format!("ADR-{digits}"));
            }
            i += 4;
        } else {
            i += 1;
        }
    }
    out
}

fn adr_number(id: &str) -> Result<u32, String> {
    id.trim_start_matches("ADR-")
        .parse::<u32>()
        .map_err(|_| format!("ADR 编号不是三位数字：{}", id))
}

fn check_adr_status(text: &str) -> Result<(), String> {
    let blocks = adr_blocks(text);
    if blocks.is_empty() {
        return Err("没有找到任何 `### ADR-` 标题".into());
    }
    let missing: Vec<&String> = blocks
        .iter()
        .filter(|(_, body)| !body.contains("**状态**"))
        .map(|(id, _)| id)
        .collect();
    if !missing.is_empty() {
        return Err(format!("以下 ADR 缺 `**状态**` 行：{:?}", missing));
    }
    Ok(())
}

fn check_adr_numbering(text: &str) -> Result<(), String> {
    let blocks = adr_blocks(text);
    let mut nums: Vec<u32> = blocks.keys().map(|id| adr_number(id)).collect::<Result<_, _>>()?;
    nums.sort_unstable();
    for (index, number) in nums.iter().enumerate() {
        if *number != index as u32 + 1 {
            return Err(format!(
                "ADR 编号不连续：期望 ADR-{:03}，实际 ADR-{:03}",
                index + 1,
                number
            ));
        }
    }
    Ok(())
}

fn check_adr_references(text: &str) -> Result<(), String> {
    let defined: BTreeSet<String> = adr_blocks(text).into_keys().collect();
    let referenced = adr_refs(text);
    let dangling: Vec<&String> = referenced
        .iter()
        .filter(|reference| !defined.contains(*reference))
        .collect();
    if !dangling.is_empty() {
        return Err(format!("引用了不存在的 ADR：{:?}", dangling));
    }
    Ok(())
}

/// 测试计数：`N 项测试` 或 `N 项验收测试`。
fn test_totals(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        let number: String = chars[start..i].iter().collect();
        let rest: String = chars[i..].iter().take(8).collect();
        if rest.starts_with(" 项测试") || rest.starts_with(" 项验收测试") {
            if let Ok(value) = number.parse::<u64>() {
                out.push(value);
            }
        }
    }
    out
}

/// 一个文件里**恰好**允许一处测试计数。多于一处就是在抄数。
fn single_test_total(text: &str, name: &str) -> Result<u64, String> {
    let totals = test_totals(text);
    match totals.len() {
        0 => Err(format!("{} 没有测试计数", name)),
        1 => Ok(totals[0]),
        n => Err(format!(
            "{} 有 {} 处测试计数 {:?}；计数只允许有一处来源",
            name, n, totals
        )),
    }
}

fn check_no_counts_in_adrs(text: &str) -> Result<(), String> {
    let blocks = adr_blocks(text);
    let offending: Vec<&String> = blocks
        .iter()
        .filter(|(_, body)| !test_totals(body).is_empty())
        .map(|(id, _)| id)
        .collect();
    if !offending.is_empty() {
        return Err(format!(
            "以下 ADR 内写了测试计数（ADR 是决策记录，不是报表）：{:?}",
            offending
        ));
    }
    Ok(())
}

/// 组件矩阵里出现的 crate 名（首列 `` `wrp-xxx` ``）。
fn matrix_crates(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter(|line| line.starts_with("| `wrp-"))
        .filter_map(|line| {
            let cell = line.split('|').nth(1)?;
            let name = cell.trim().trim_start_matches('`');
            let name = name.split('`').next()?;
            if name.starts_with("wrp-") {
                Some(name.to_string())
            } else {
                None
            }
        })
        .collect()
}

/// 不在矩阵里的 crate。`wrp-cli` 是演示二进制，不是框架组件。
const MATRIX_EXEMPT: &[&str] = &["wrp-cli"];

fn check_crate_matrix(text: &str, on_disk: &BTreeSet<String>) -> Result<(), String> {
    let documented = matrix_crates(text);
    let mut problems = Vec::new();

    for krate in on_disk {
        if MATRIX_EXEMPT.contains(&krate.as_str()) {
            continue;
        }
        if !documented.contains(krate) {
            problems.push(format!("crate {} 在磁盘上但不在组件矩阵里", krate));
        }
    }
    for name in &documented {
        if !on_disk.contains(name) {
            problems.push(format!("组件矩阵里的 {} 在磁盘上不存在", name));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("；"))
    }
}

/// 测试矩阵里的 T-NN 编号。
fn t_ids(text: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("| T-") else {
            continue;
        };
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = digits.parse::<u32>() {
            out.push(n);
        }
    }
    out
}

fn check_test_ids(text: &str) -> Result<u32, String> {
    let mut ids = t_ids(text);
    if ids.is_empty() {
        return Err("测试矩阵里没有 T-NN 行".into());
    }
    ids.sort_unstable();
    let total = ids.len();
    ids.dedup();
    if ids.len() != total {
        return Err("测试矩阵里有重复的 T-NN".into());
    }
    for (index, id) in ids.iter().enumerate() {
        if *id != index as u32 + 1 {
            return Err(format!(
                "测试编号不连续：期望 T-{:02}，实际 T-{:02}",
                index + 1,
                id
            ));
        }
    }
    Ok(*ids.last().expect("non-empty"))
}

/// 「T-01..T-NN」范围短语必须与矩阵实际最大编号一致。
///
/// 范围短语的两种写法：`T-01..T-NN`（半角两点）与 `T-01–T-NN`（en dash）。
///
/// **两种都要认。** 上一版只认前者，于是 §8 标题里的 `T-01–T-14`（en dash）
/// 逃过了检查，而矩阵早就到 T-43——一处真实的漂移就藏在这一个字符里。
const RANGE_PREFIXES: &[&str] = &["T-01..T-", "T-01\u{2013}T-"];

/// **逐处校验，不是只看第一处**：同一份文档里这句话可能出现多次（页首、§8、§9），
/// 只验第一处等于默认其余几处不会漂移——而它们正是最容易忘记改的地方。
fn check_range_phrase(text: &str, max_id: u32) -> Result<(), String> {
    let mut checked = 0usize;
    let mut bad = Vec::new();
    for needle in RANGE_PREFIXES {
        let mut cursor = 0usize;
        while let Some(offset) = text[cursor..].find(needle) {
            let at = cursor + offset;
            let tail = &text[at + needle.len()..];
            let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u32>() {
                checked += 1;
                if n != max_id {
                    bad.push(n);
                }
            }
            cursor = at + needle.len();
        }
    }
    if bad.is_empty() {
        return Ok(());
    }
    let shown: Vec<String> = bad.iter().map(|n| format!("T-{:02}", n)).collect();
    Err(format!(
        "范围短语 {:?} 与矩阵最大编号 T-{:02} 不一致（共查了 {} 处）",
        shown, max_id, checked
    ))
}

/// 文档里声明的 trait 名（`pub trait <名字>`）。
///
/// 只认**行首**的声明：正文里用反引号提到的 `pub trait X` 不算声明。
fn declared_traits(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("pub trait ") else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            out.insert(name);
        }
    }
    out
}

/// 源码里真实存在的 trait 名。
fn traits_in_source() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for path in rust_sources(&repo_root().join("crates")) {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("读不到 {}：{}", path.display(), e));
        out.extend(declared_traits(&text));
    }
    out
}

/// 文档声明的 trait 必须能在源码里找到。
///
/// **抓的是「文档替代码许愿」**：上一版 §4 声明了 7 个 trait（含 `StateDiff`、
/// `RegionHandle` 等根本不存在的类型），而全仓只有 `RuleKernel` 一个。
/// 这条检查让「声明了但没有」直接判红。
fn check_declared_traits(
    docs: &[(&str, &str)],
    source: &BTreeSet<String>,
) -> Result<(), String> {
    let mut problems = Vec::new();
    for (name, text) in docs {
        for declared in declared_traits(text) {
            if !source.contains(&declared) {
                problems.push(format!(
                    "{} 声明了 `pub trait {}`，但 crates/*/src 里找不到",
                    name, declared
                ));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("；"))
    }
}

/// 测试函数名里的 T 编号：`fn tNN_...`。
///
/// 只认两位数字，所以 `fn the_checker_...`（`t` 后面不是数字）不会被误认。
fn test_fn_ids(source: &str) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for line in source.lines() {
        let Some(rest) = line.trim_start().strip_prefix("fn t") else {
            continue;
        };
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.len() != 2 {
            continue;
        }
        if let Ok(n) = digits.parse::<u32>() {
            out.insert(n);
        }
    }
    out
}

/// 矩阵里有、但没有独立 `fn tNN_` 的编号。**每一条都要写理由。**
///
/// T-29（双签罚没）的判定由 `wrp-settle` 的 4 个单测 + `slash` 子命令共同覆盖，
/// 没有单独的端到端函数——这是实装事实，不是遗漏。
const TEST_FN_EXEMPT: &[u32] = &[29];

/// 文档矩阵的 T 编号 ↔ 真实测试函数名，必须互相覆盖。
///
/// 此前文档写「`acceptance.rs` 里的函数名与 ID 一一对应」，而 T-29 / T-33 都不在
/// 那个文件里。矩阵是给人看的清单，函数是真实存在的代码，两边必须能对上。
fn check_test_fn_coverage(
    doc_ids: &BTreeSet<u32>,
    fn_ids: &BTreeSet<u32>,
) -> Result<(), String> {
    let mut problems = Vec::new();
    for id in doc_ids {
        if !fn_ids.contains(id) && !TEST_FN_EXEMPT.contains(id) {
            problems.push(format!(
                "矩阵里有 T-{:02}，但找不到 `fn t{:02}_`（若确实没有，必须登记进 TEST_FN_EXEMPT 并写理由）",
                id, id
            ));
        }
    }
    for id in fn_ids {
        if !doc_ids.contains(id) {
            problems.push(format!("存在 `fn t{:02}_`，但矩阵里没有 T-{:02}", id, id));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("；"))
    }
}

/// `## N.` 形式的章节编号与标题。
fn heading_numbers(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("## ") else {
            continue;
        };
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() || !rest[digits.len()..].starts_with('.') {
            continue;
        }
        out.push((digits, rest.trim().to_string()));
    }
    out
}

/// 同一份文档里 `## N.` 编号不得重复。
///
/// 抓的是**编辑残留**：实现册末尾曾同时存在 `## 11. 实现红线` 与一个被截断的
/// `## 10. 实现红线`，而此前没有任何检查看章节标题。
fn check_heading_numbers(name: &str, text: &str) -> Result<(), String> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut dup = Vec::new();
    for (num, title) in heading_numbers(text) {
        if let Some(prev) = seen.get(&num) {
            dup.push(format!("`## {}.` 出现两次：`{}` 与 `{}`", num, prev, title));
        } else {
            seen.insert(num, title);
        }
    }
    if dup.is_empty() {
        Ok(())
    } else {
        Err(format!("{}：{}", name, dup.join("；")))
    }
}

/// 递归收集 `.rs` 源文件。
fn rust_sources(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(rust_sources(&path));
        } else if path.extension().map(|e| e == "rs").unwrap_or(false) {
            out.push(path);
        }
    }
    out
}


/// CLI 用法串里的子命令：`usage: wrp-cli <a|b|c>`
fn cli_commands(source: &str) -> BTreeSet<String> {
    let Some(at) = source.find("usage: wrp-cli <") else {
        return BTreeSet::new();
    };
    let tail = &source[at + "usage: wrp-cli <".len()..];
    let end = tail.find('>').unwrap_or(tail.len());
    tail[..end]
        .split('|')
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect()
}

/// 验证脚本里登记了成功标记的用例：`name|MARKER|arg`
fn verify_cases(script: &str) -> BTreeSet<String> {
    script
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('|');
            let name = parts.next()?.trim();
            let marker = parts.next()?.trim();
            parts.next()?;
            // 标记形如 `REPLAY_OK` 或 `RULES_HASH=`：全大写字母/数字/下划线，可带一个等号。
            // 早期版本这里要求「必须以 = 结尾」，结果只认出了 `RULES_HASH=` 一条，
            // 其余 26 条全被当成散文丢掉——解析器静默失效正是最坏情况。
            if name.is_empty() || marker.is_empty() {
                return None;
            }
            if !marker
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' || c == '=')
            {
                return None;
            }
            if !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
                return None;
            }
            Some(name.to_string())
        })
        .collect()
}

/// 需要特殊方式跑的：要两个进程（`p2p`/`node`），或只测耗时（`bench`）。
const VERIFY_EXEMPT: &[&str] = &["p2p", "node", "bench"];

fn check_cli_coverage(cli_source: &str, script: &str) -> Result<(), String> {
    let commands = cli_commands(cli_source);
    if commands.is_empty() {
        return Err("CLI 源码里找不到 usage 子命令清单".into());
    }
    let cases = verify_cases(script);
    if cases.is_empty() {
        return Err("验证脚本里找不到任何用例".into());
    }
    let missing: Vec<&String> = commands
        .iter()
        .filter(|name| !VERIFY_EXEMPT.contains(&name.as_str()))
        .filter(|name| !cases.contains(*name))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "以下子命令有实现但验证脚本没覆盖：{:?}——新增命令必须同时登记成功标记",
            missing
        ))
    }
}


/// 入门文档里提到的 `wrp-cli -- <cmd>`。
fn mentioned_commands(text: &str) -> BTreeSet<String> {
    let needle = "wrp-cli -- ";
    let mut out = BTreeSet::new();
    let mut cursor = 0;
    while let Some(offset) = text[cursor..].find(needle) {
        let at = cursor + offset + needle.len();
        let name: String = text[at..]
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
            .collect();
        if !name.is_empty() {
            out.insert(name);
        }
        cursor = at;
    }
    out
}

/// 入门文档的两条硬要求：
/// ① 必须有「它不保证什么」小节且至少 3 条——这是给读者的诚实边界，不能省；
/// ② 里面提到的命令必须真实存在——写给新人看的命令如果跑不通，比没有更糟。
fn check_overview(overview: &str, cli_source: &str) -> Result<(), String> {
    let mut problems = Vec::new();

    let Some(at) = overview.find("它不保证什么") else {
        return Err("入门文档缺少「它不保证什么」一节".into());
    };
    // 该节之后的编号列表条目
    let tail = &overview[at..];
    let end = tail.find("\n## ").unwrap_or(tail.len());
    let bullets = tail[..end]
        .lines()
        .filter(|line| {
            let t = line.trim_start();
            t.starts_with("1. ") || t.starts_with("2. ") || t.starts_with("3. ")
                || t.starts_with("4. ") || t.starts_with("5. ") || t.starts_with("6. ")
                || t.starts_with("7. ")
        })
        .count();
    if bullets < 3 {
        problems.push(format!("「它不保证什么」只有 {} 条，少于 3 条", bullets));
    }

    let known = cli_commands(cli_source);
    if known.is_empty() {
        problems.push("无法解析 CLI 子命令，命令校验失效".into());
    } else {
        let mentioned = mentioned_commands(overview);
        let unknown: Vec<&String> = mentioned
            .iter()
            .filter(|name| !known.contains(*name))
            .collect();
        if !unknown.is_empty() {
            problems.push(format!("入门文档提到的命令不存在：{:?}", unknown));
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("；"))
    }
}

// ---------------------------------------------------------------- 真实文档

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn doc(relative: &str) -> String {
    let path = repo_root().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("读不到 {}：{}", path.display(), e))
}

fn crates_on_disk() -> BTreeSet<String> {
    let dir = repo_root().join("crates");
    let mut out = BTreeSet::new();
    for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("读不到 crates/：{}", e)) {
        let entry = entry.expect("dir entry");
        if !entry.file_type().expect("file type").is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("wrp-") {
            out.insert(name);
        }
    }
    out
}

#[test]
fn the_real_documentation_passes_every_check() {
    let architecture = doc("docs/01-architecture.md");
    let tech = doc("docs/02-tech-stack.md");
    let implementation = doc("docs/03-implementation.md");
    let readme = doc("README.md");

    fn record(failures: &mut Vec<String>, label: &str, result: Result<(), String>) {
        if let Err(e) = result {
            failures.push(format!("[{}] {}", label, e));
        }
    }

    let mut failures = Vec::new();

    record(&mut failures, "ADR 状态完整", check_adr_status(&architecture));
    record(&mut failures, "ADR 编号连续", check_adr_numbering(&architecture));
    record(&mut failures, "ADR 引用可解析", check_adr_references(&architecture));
    record(&mut failures, "ADR 不写测试计数", check_no_counts_in_adrs(&architecture));
    record(
        &mut failures,
        "组件矩阵与磁盘一致",
        check_crate_matrix(&architecture, &crates_on_disk()),
    );

    // CLI 子命令 ↔ 验证脚本：新增命令却不登记，等于新增了「没人跑」的代码。
    let overview = doc("docs/00-overview.md");
    record(
        &mut failures,
        "入门文档",
        check_overview(&overview, &doc("crates/wrp-cli/src/main.rs")),
    );

    record(
        &mut failures,
        "子命令都被验证脚本覆盖",
        check_cli_coverage(
            &doc("crates/wrp-cli/src/main.rs"),
            &doc("scripts/verify.sh"),
        ),
    );

    // 01 / 02 不应出现测试计数（只在实现册与 README 各一处）
    for (name, text) in [
        ("00-overview.md", &overview),
        ("01-architecture.md", &architecture),
        ("02-tech-stack.md", &tech),
    ] {
        let totals = test_totals(text);
        if !totals.is_empty() {
            failures.push(format!("[计数唯一] {} 出现测试计数 {:?}", name, totals));
        }
    }

    let max_id = match check_test_ids(&implementation) {
        Ok(n) => Some(n),
        Err(e) => {
            failures.push(format!("[测试编号连续] {}", e));
            None
        }
    };
    if let Some(max) = max_id {
        record(&mut failures, "范围短语一致", check_range_phrase(&implementation, max));
    }

    // 文档声明的 trait 必须真实存在——否则就是文档替代码许愿。
    record(
        &mut failures,
        "声明的 trait 真实存在",
        check_declared_traits(
            &[
                ("00-overview.md", &overview),
                ("01-architecture.md", &architecture),
                ("02-tech-stack.md", &tech),
                ("03-implementation.md", &implementation),
            ],
            &traits_in_source(),
        ),
    );

    // 章节编号不得重复（编辑残留）。
    for (name, text) in [
        ("00-overview.md", &overview),
        ("01-architecture.md", &architecture),
        ("02-tech-stack.md", &tech),
        ("03-implementation.md", &implementation),
    ] {
        record(&mut failures, "章节编号不重复", check_heading_numbers(name, text));
    }

    // 矩阵 T 编号 ↔ 真实测试函数名。
    let mut doc_ids: BTreeSet<u32> = t_ids(&implementation).into_iter().collect();
    doc_ids.extend(t_ids(&readme));
    let mut fn_ids = test_fn_ids(&doc("crates/wrp-cli/tests/acceptance.rs"));
    for path in rust_sources(&repo_root().join("examples")) {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("读不到 {}：{}", path.display(), e));
        fn_ids.extend(test_fn_ids(&text));
    }
    record(
        &mut failures,
        "T 编号与测试函数互相覆盖",
        check_test_fn_coverage(&doc_ids, &fn_ids),
    );

    // 计数只允许一处来源；两处必须相等
    match (
        single_test_total(&implementation, "03-implementation.md"),
        single_test_total(&readme, "README.md"),
    ) {
        (Ok(a), Ok(b)) if a == b => {}
        (Ok(a), Ok(b)) => failures.push(format!(
            "[计数一致] 实现册写 {}，README 写 {}",
            a, b
        )),
        (Err(e), _) | (_, Err(e)) => failures.push(format!("[计数唯一] {}", e)),
    }

    // 非平凡性：检查器必须**真的看到了东西**。
    // 没有这一段的后果是：解析器悄悄失效（比如矩阵换了表头格式），
    // 所有检查都对着空集合通过——绿色的、什么也没查的测试。
    let adr_count = adr_blocks(&architecture).len();
    assert!(adr_count >= 40, "只解析到 {} 个 ADR，解析器可能失效", adr_count);

    let documented = matrix_crates(&architecture);
    assert!(
        documented.len() >= 15,
        "组件矩阵只解析到 {} 行，解析器可能失效",
        documented.len()
    );

    let ids = t_ids(&implementation);
    assert!(ids.len() >= 35, "测试矩阵只解析到 {} 行 T-NN", ids.len());

    assert!(
        implementation.contains("T-01..T-"),
        "范围短语不存在，check_range_phrase 等于没检查"
    );

    assert!(
        cli_commands(&doc("crates/wrp-cli/src/main.rs")).len() >= 20,
        "CLI 子命令解析器可能失效"
    );
    assert!(
        verify_cases(&doc("scripts/verify.sh")).len() >= 20,
        "验证脚本用例解析器可能失效"
    );

    let counts = test_totals(&implementation);
    assert_eq!(counts.len(), 1, "实现册的计数不唯一：{:?}", counts);

    // 新增四条检查的非平凡性：解析器失效时它们会对着空集合「通过」。
    //
    // **注意不要在这里硬编码具体名字**：早先我写的是
    // `declared_traits(&implementation).contains("RuleKernel")`，
    // 结果把文档里的 trait 名改坏时，先炸的是这条断言，
    // 真正有用的「声明了但源码里没有」被它盖掉了。
    // 非平凡性只该断言「解析到了东西」，具体对错交给 failures 报告。
    let source_traits = traits_in_source();
    assert!(
        !source_traits.is_empty(),
        "源码里一个 trait 都没解析到，trait 解析器失效"
    );
    assert!(
        !declared_traits(&implementation).is_empty(),
        "实现册 §4 里没解析到任何 trait 声明，检查等于没跑"
    );
    assert!(
        heading_numbers(&implementation).len() >= 10,
        "实现册只解析到 {} 个 `## N.` 标题，章节检查可能失效",
        heading_numbers(&implementation).len()
    );
    assert!(
        fn_ids.len() >= 35,
        "只解析到 {} 个 `fn tNN_`，与矩阵的交叉核对可能失效",
        fn_ids.len()
    );

    assert!(failures.is_empty(), "文档检查失败：\n{}", failures.join("\n"));
}

// ---------------------------------------------------------------- 负样本

#[test]
fn the_checker_rejects_an_adr_without_a_status_line() {
    let bad = "### ADR-001 没有状态\n- **Decision**：做点什么。\n";
    assert!(check_adr_status(bad).is_err(), "缺状态行必须被抓到");
}

#[test]
fn the_checker_rejects_a_gap_in_adr_numbering() {
    let bad = "### ADR-001 甲\n- **状态**：ok\n\n### ADR-003 丙\n- **状态**：ok\n";
    let err = check_adr_numbering(bad).expect_err("跳号必须被抓到");
    assert!(err.contains("ADR-002"), "错误信息要指出缺哪一号：{}", err);
}

#[test]
fn the_checker_rejects_a_dangling_adr_reference() {
    let bad = "### ADR-001 甲\n- **状态**：ok\n\n见 ADR-099。\n";
    assert!(check_adr_references(bad).is_err(), "悬空引用必须被抓到");
}

#[test]
fn the_checker_rejects_a_test_count_inside_an_adr() {
    let bad = "### ADR-001 甲\n- **状态**：ok，已实装（14 项测试）。\n";
    assert!(check_no_counts_in_adrs(bad).is_err(), "ADR 里的计数必须被抓到");
}

#[test]
fn the_checker_rejects_a_second_test_count() {
    let bad = "合计 **403 项测试，0 失败**。\n另见 401 项测试。\n";
    assert!(
        single_test_total(bad, "synthetic").is_err(),
        "同一个数写两处必须被抓到"
    );
    // 只有一处时允许
    assert_eq!(single_test_total("合计 **403 项测试。", "synthetic"), Ok(403));
}

#[test]
fn the_checker_rejects_an_undocumented_crate() {
    let matrix = "| `wrp-spec` | a | b | c | d | 已实装 |\n";
    let mut disk = BTreeSet::new();
    disk.insert("wrp-spec".to_string());
    disk.insert("wrp-brandnew".to_string());
    let err = check_crate_matrix(matrix, &disk).expect_err("新 crate 没写进矩阵必须被抓到");
    assert!(err.contains("wrp-brandnew"), "{}", err);

    // 反向：矩阵里留着已删的 crate
    let mut disk2 = BTreeSet::new();
    disk2.insert("wrp-spec".to_string());
    let stale = "| `wrp-spec` | a | b | c | d | 已实装 |\n| `wrp-gone` | a | b | c | d | 已实装 |\n";
    let err2 = check_crate_matrix(stale, &disk2).expect_err("幽灵 crate 必须被抓到");
    assert!(err2.contains("wrp-gone"), "{}", err2);
}

#[test]
fn the_checker_rejects_a_gap_in_test_ids() {
    let bad = "| T-01 | a |\n| T-03 | c |\n";
    let err = check_test_ids(bad).expect_err("跳号必须被抓到");
    assert!(err.contains("T-02"), "{}", err);

    let dup = "| T-01 | a |\n| T-01 | a |\n";
    assert!(check_test_ids(dup).is_err(), "重复编号必须被抓到");
}

#[test]
fn the_checker_rejects_a_stale_range_phrase() {
    let text = "截至本轮，T-01..T-35 全部实装。";
    let err = check_range_phrase(text, 42).expect_err("范围过期必须被抓到");
    assert!(err.contains("T-35") && err.contains("T-42"), "{}", err);

    assert!(check_range_phrase("截至本轮，T-01..T-42 全部实装。", 42).is_ok());
    // 没有范围短语时不报错（不是所有文档都有）
    assert!(check_range_phrase("无关文本。", 42).is_ok());
}

#[test]
fn the_checker_checks_every_range_phrase_not_just_the_first() {
    // 只验第一处的实现会漏掉第二处——而第二处正是最容易忘记改的。
    let text = "开头的 T-01..T-42 是对的。\n后面的 T-01..T-35 已经过期。";
    let err = check_range_phrase(text, 42).expect_err("第二处过期必须被抓到");
    assert!(err.contains("T-35"), "{}", err);
}

#[test]
fn the_checker_rejects_a_command_missing_from_the_verifier() {
    let cli = "usage: wrp-cli <alpha|beta|p2p>";
    let script = "alpha|ALPHA_OK=|alpha\n";
    let err = check_cli_coverage(cli, script).expect_err("beta 没被覆盖必须被抓到");
    assert!(err.contains("beta"), "{}", err);

    // 补齐 beta 之后应当通过；p2p 需要双进程，豁免
    let ok = "alpha|ALPHA_OK=|alpha\nbeta|BETA_OK=|beta\n";
    assert!(check_cli_coverage(cli, ok).is_ok(), "alpha/beta 都覆盖了，p2p 豁免，应当通过");

    // 只豁免 p2p，不豁免 beta
    let only_p2p = "alpha|ALPHA_OK=|alpha\np2p|P2P_OK=|p2p\n";
    assert!(
        check_cli_coverage(cli, only_p2p).is_err(),
        "beta 没覆盖、又不属于豁免项，不能被放过"
    );
}

#[test]
fn the_checker_rejects_a_case_table_it_cannot_parse() {
    // 解析器静默失效是最坏情况：两边都变空，覆盖检查就变成永远通过。
    assert!(check_cli_coverage("no usage here", "alpha|ALPHA_OK=|alpha").is_err());
    assert!(check_cli_coverage("usage: wrp-cli <alpha>", "not a case line").is_err());
}

#[test]
fn the_checker_rejects_an_overview_without_honest_boundaries() {
    let cli = "usage: wrp-cli <alpha>";
    let bad = "## 7. 下一步\n没有边界一节。";
    assert!(check_overview(bad, cli).is_err(), "缺「不保证什么」必须被抓到");

    let too_few = "## 6. 它不保证什么\n1. 只写了一条。\n\n## 7. 下一步\n";
    let err = check_overview(too_few, cli).expect_err("少于 3 条必须被抓到");
    assert!(err.contains("少于 3 条"), "{}", err);

    let three = "## 6. 它不保证什么\n1. a\n2. b\n3. c\n\n## 7. 下一步\n";
    assert!(check_overview(three, cli).is_ok());
}

#[test]
fn the_checker_rejects_a_command_in_the_overview_that_does_not_exist() {
    let cli = "usage: wrp-cli <alpha>";
    let bad = "## 6. 它不保证什么\n1. a\n2. b\n3. c\n\n```\ncargo run -- wrp-cli -- ghost\n```\n";
    let err = check_overview(bad, cli).expect_err("不存在的命令必须被抓到");
    assert!(err.contains("ghost"), "{}", err);
}

#[test]
fn the_checker_rejects_a_range_phrase_written_with_an_en_dash() {
    // 这是真实漏检：§8 标题写的是 `T-01–T-14`（en dash），旧检查器只认 `T-01..T-`，
    // 于是矩阵早就到 T-43 也照样绿。
    let bad = "**已实装并通过（T-01\u{2013}T-14，全绿）**";
    let err = check_range_phrase(bad, 43).expect_err("en dash 写法必须被抓到");
    assert!(err.contains("T-14"), "{}", err);

    assert!(check_range_phrase("**已实装并通过（T-01\u{2013}T-43，全绿）**", 43).is_ok());
}

#[test]
fn the_checker_rejects_a_trait_the_source_does_not_have() {
    let mut source = BTreeSet::new();
    source.insert("RuleKernel".to_string());

    let lying = "```rust\npub trait RuleKernel: Send + Sync {}\npub trait Network: Send + Sync {}\n```\n";
    let err = check_declared_traits(&[("x.md", lying)], &source)
        .expect_err("声明了源码里没有的 trait 必须被抓到");
    assert!(err.contains("Network"), "{}", err);

    let honest = "```rust\npub trait RuleKernel: Send + Sync {}\n```\n";
    assert!(check_declared_traits(&[("x.md", honest)], &source).is_ok());

    // 反引号里提到的 `pub trait X` 不算声明，不能误报。
    let mention = "| `RuleKernel` | `pub trait RuleKernel` | ✅ |\n";
    assert!(
        check_declared_traits(&[("x.md", mention)], &source).is_ok(),
        "正文引用不是声明，不该判红"
    );
}

#[test]
fn the_checker_rejects_a_test_id_with_no_function_and_a_function_with_no_id() {
    let doc_ids: BTreeSet<u32> = [1u32, 2, 3].into_iter().collect();
    let fn_ids: BTreeSet<u32> = [1u32, 2, 9].into_iter().collect();

    let err = check_test_fn_coverage(&doc_ids, &fn_ids).expect_err("两边不一致必须被抓到");
    assert!(err.contains("T-03"), "矩阵有但没有函数：{}", err);
    assert!(err.contains("T-09"), "有函数但矩阵没有：{}", err);

    // T-29 登记在 TEST_FN_EXEMPT 里，矩阵有它而没有函数是允许的。
    let with_exempt: BTreeSet<u32> = [1u32, 29].into_iter().collect();
    let only_one: BTreeSet<u32> = [1u32].into_iter().collect();
    assert!(
        check_test_fn_coverage(&with_exempt, &only_one).is_ok(),
        "已登记豁免的编号不该判红"
    );
}

#[test]
fn the_checker_rejects_a_duplicated_section_number() {
    // 真实残留：实现册末尾同时有 `## 11. 实现红线` 与被截断的 `## 10. 实现红线`。
    let bad = "## 10. 性能实测\n内容\n\n## 11. 实现红线\n内容\n\n## 10. 实现红线\n内容\n";
    let err = check_heading_numbers("x.md", bad).expect_err("重复编号必须被抓到");
    assert!(err.contains("## 10."), "{}", err);

    let ok = "## 10. 性能实测\n内容\n\n## 11. 实现红线\n内容\n";
    assert!(check_heading_numbers("x.md", ok).is_ok());

    // 没有编号的标题（如 `## 一句话`）不参与，不该误报。
    assert!(check_heading_numbers("x.md", "## 一句话\n## 另一句\n").is_ok());
}
