"""Check the module review against both design catalogs and the actual Cargo workspace.

Offline structural checks only. A named historical trial is not acceptance of an
entire module or of the current working tree. Python 3.11+ standard library.
"""
from __future__ import annotations

import argparse
from collections import Counter
from graphlib import TopologicalSorter, CycleError
import json
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
import tomllib

if __package__:
    from .evidence import replica
else:
    from evidence import replica

ROOT = Path(__file__).resolve().parents[1]
MAP = "specs/architecture/module-map-v1.json"
CONTRACTS = "specs/architecture/module-contracts-v2-candidate.json"
INDEX = "docs/current/architecture/module-index.md"
PLAN = "specs/architecture/v1.2.json"
RELEASE = "specs/release/v1-design-plan.json"
REPLICAS = "specs/validation/runs/replica-physical-20261222.json"
COMPARISON = "specs/validation/runs/replica-comparison-20261222.json"
ACCOUNT_ASSETS = "specs/validation/runs/account-assets-comparison-20261222-v4.json"
LINK = "experiments/wrp-link/three-host-alpha2.json"
PAIR = "specs/validation/runs/workshop-pair-20261222.json"
WORKSHOP = "specs/validation/runs/workshop-journal-physical-20261222.json"
EARLIER_WORKSHOP = "specs/validation/runs/workshop-physical-20261222.json"
LAYERS = ('协议与接入', '身份与治理', '状态与复制', '节点运行时', '资源与计算', '应用体验', '开发运维与演进')
ORIGINAL = {
    "Connection": "Link/WRP-Connection", "Identity": "ID", "Compute": "Calc",
    "Social": "Society", "Interaction": "Interact", "Arbitration": "Arbitrament",
    **{x: x for x in "Security IO Store IM Event State Asset Things Domain Agent World Runtime Examples".split()},
}
SUPPORT = "Protocol Authorization Replication Content Vault SDK Ops Evolution".split()
STATUS = {"design": "仅设计", "fragment": "分散实现", "local": "局部验证", "pair": "部分两机", "physical": "部分三机"}
LISTS = ("requires", "components", "interfaces", "architecture", "release", "code", "physical")


def unique_object(items):
    result = {}
    for k, value in items:
        if k in result:
            raise ValueError(f"duplicate JSON key {k}")
        result[k] = value
    return result


def load(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf8"), object_pairs_hook=unique_object)


def require(test, message):
    if not test:
        raise ValueError(message)


def local_file(rel):
    p = PurePosixPath(rel)
    require(rel == p.as_posix() and "\\" not in rel and not p.is_absolute()
            and not PureWindowsPath(rel).drive and ".." not in p.parts, f"invalid repository path {rel}")
    target = (ROOT / rel).resolve()
    require(target.is_relative_to(ROOT) and target.is_file(), f"missing repository file {rel}")
    return target


def one_each(ids, expected, group):
    actual = Counter(ids)
    require(actual == Counter(list(expected)), f"{group} must be covered exactly once")


def acyclic(graph, label):
    for name, needs in graph.items():
        require(set(needs) <= graph.keys(), f"{label}: {name} has unknown dependencies")
    try:
        TopologicalSorter(graph).prepare()
    except CycleError as e:
        raise ValueError(f"{label} cycle {e.args[-1]}") from None


def cargo_graph():
    """Production path dependencies only. Separate workspace for the Link client."""
    members = tomllib.loads(local_file("Cargo.toml").read_text(encoding="utf8"))["workspace"]["members"]
    graph = {}
    for directory in [*members, "experiments/wrp-link"]:
        path = local_file(directory + "/Cargo.toml")
        doc = tomllib.loads(path.read_text(encoding="utf8"))
        name = doc["package"]["name"]
        require(name not in graph, f"duplicate crate {name}")
        graph[name] = []
        for dep, item in doc.get("dependencies", {}).items():
            if isinstance(item, dict) and "path" in item:
                dep_name = item.get("package", dep)
                require((path.parent / item["path"]).resolve() == ROOT / "crates" / dep_name,
                        f"{name} depends on an unexpected local path for {dep_name}")
                graph[name].append(dep_name)
    acyclic(graph, "Cargo")
    return graph


def historical_checks():
    replicas, link = load(REPLICAS), load(LINK)
    require(replicas["passed"] is True and link["passed"] is True, "missing successful historical trials")
    checks = {f"{group}/{check}" for group, names in replicas["checks"].items() for check in names}
    require(replicas["checks_passed"] == len(checks), "physical trial count mismatch")
    for run in link["runs"]:
        if run["fresh_process_replays"] == 3 and run["recovery_source"] == "second":
            checks.add("link/" + run["mode"])
    earlier = physical_workshop_checks(load(EARLIER_WORKSHOP))
    current = physical_workshop_checks(load(WORKSHOP))
    require(earlier < current and all(name.startswith("journal-") for name in current - earlier),
            "journal trial must rerun the previous workshop checks")
    checks.update("workshop/" + case for case in current)
    matched = replica.validate(load(COMPARISON))
    require({name for name in checks if not name.startswith("link/")} <= matched,
            "six-group trial must include prior four-service and workshop checks")
    joint = replica.validate(load(ACCOUNT_ASSETS))
    require(joint and all(name.startswith("account-assets/") for name in joint),
            "missing separate distributed account trial")
    return checks | matched | joint


def physical_workshop_checks(report):
    """Do not promote a cohosted process run to physical-host coverage."""
    require(report["schema"] == "wrp-rust-physical-replication/1" and report["passed"] is True
            and report["physical_hosts"] == 3 and report["voter_hosts"] == [1, 2, 3]
            and report["changed_inputs"] == [] and report["temporary_directories_removed"] == 3,
            "invalid three-host workshop scope")
    workshop = report["workshop"]
    require([(r["member"], r["host"]) for r in workshop["physical_voters"]] == [(1, 1), (2, 2), (3, 3)]
            and workshop["client_routing"]["public_ipv6_acceptance"] is False
            and workshop["replica_profile"] == "wrp-workshop-raft-quic-alpha/1"
            and workshop["initial_leader"] != workshop["replacement_leader"]
            and all(workshop[k] in (1, 2, 3) for k in ("initial_leader", "replacement_leader", "restored_leader")),
            "inconsistent three-host placement or acceptance")
    remotes = report["remote_prebuilt"]
    require(len(remotes) == 2 and {r["target"] for r in remotes} ==
            {"aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"}
            and all(r["ssh_pin_matches_prior_evidence"] is True for r in remotes),
            "missing remote workshop hosts")
    cases = report["checks"]
    require(isinstance(cases, list) and len(cases) == len(set(cases)) == report["checks_passed"]
            and all(isinstance(case, str) and case for case in cases)
            and "physical-voters-share-static-authorization-policy" in cases
            and not any(case.startswith("cohosted-") for case in cases), "physical workshop case set")
    return set(cases)


def pair_checks(report):
    """Separate process votes from independently placed machines."""
    require(report["schema"] == "wrp-rust-two-host-workshop/1" and report["passed"] is True
            and report["physical_hosts"] == 2 and report["voter_hosts"] == [1, 2, 2]
            and report["changed_inputs"] == [] and report["temporary_directories_removed"] == 3,
            "invalid two-host workshop scope")
    workshop = report["workshop"]
    require([(r["member"], r["host"]) for r in workshop["physical_voters"]] == [(1, 1), (2, 2), (3, 2)]
            and workshop["client_routing"]["public_ipv6_acceptance"] is False
            and workshop["replica_profile"] == "wrp-workshop-raft-quic-alpha/1",
            "inconsistent workshop placement or acceptance")
    cases = report["checks"]
    require(isinstance(cases, list) and len(cases) == len(set(cases)) == report["checks_passed"]
            and all(isinstance(case, str) and case for case in cases), "workshop case count")
    return set(cases)


REVIEW_LEVELS = {"scenario": "相关场景测试", "building_block": "相关基础代码", "unmapped": "未定位实现"}


def review_pairs(row, contract, cache=None):
    """Check links, labels and exact operation/role coverage, never test success."""
    cache = {} if cache is None else cache
    name = row["id"]
    expected = [(role, op["name"]) for op in contract["operations"] for role in op["handler_roles"]]
    actual = []
    items = row.get("operation_review")
    require(isinstance(items, list) and items, f"{name} missing operation review")
    for item in items:
        require(isinstance(item, dict) and set(item) == {"role", "operations", "level", "source", "test", "scope"},
                f"{name} malformed operation review")
        role, ops, level = item["role"], item["operations"], item["level"]
        require(isinstance(role, str) and isinstance(ops, list) and ops and all(isinstance(op, str) for op in ops)
                and isinstance(level, str) and level in REVIEW_LEVELS, f"{name} invalid review target")
        actual.extend((role, op) for op in ops)
        text, src, test = item["scope"], item["source"], item["test"]
        require(isinstance(text, str) and text.strip() and not any(c in text for c in "\n\r|"),
                f"{name} invalid review scope")
        if level == "unmapped":
            require(src is None and test is None, f"{name} unsupported evidence for unmapped operation")
            continue
        require(isinstance(src, str) and src.endswith((".rs", ".py")) and
                src.startswith(("crates/", "experiments/", "tools/")), f"{name} invalid implementation")
        local_file(src)
        if level == "building_block":
            require(test is None, f"{name} building block cannot claim a scenario")
            continue
        require(isinstance(test, dict) and set(test) == {"path", "name"}, f"{name} invalid scenario")
        path, target = test["path"], test["name"]
        require(isinstance(path, str) and path.startswith("crates/") and path.endswith(".rs") and
                isinstance(target, str) and re.fullmatch(r"[a-zA-Z_]\w*", target), f"{name} invalid test reference")
        if path not in cache:
            source = local_file(path).read_text(encoding="utf8")
            cache[path] = Counter(re.findall(
                r"(?m)^[ \t]*#\[(?:tokio::)?test(?:\([^\n]*?\))?\]\s*(?:async )?fn (\w+)\(", source))
        require(cache[path][target] == 1, f"{name} missing or ambiguous scenario {target}")
    one_each(actual, expected, f"{name} role/operation review")


def review_counts(rows):
    return Counter(item["level"] for row in rows for item in row["operation_review"]
                   for _ in item["operations"])


def render_operation_review(row):
    counts = review_counts([row])
    total = sum(counts.values())
    lines = ["", f"<details><summary>查看 {total} 组角色与操作的实现依据</summary>", "",
             "| 角色 | 操作 | 关联范围 | 实现入口与测试 | 适用范围和缺口 |", "|---|---|---|---|---|"]
    for entry in row["operation_review"]:
        source, test = entry["source"], entry["test"]
        proof = f"[源码](../../../{source})" if source else "待接入"
        if test:
            proof += f""" · [测试](../../../{test['path']} "{test['name']}")"""
        operations = "、".join(f"`{n}`" for n in entry["operations"])
        lines.append(f"| `{entry['role']}` | {operations} | {REVIEW_LEVELS[entry['level']]} | "
                     f"{proof} | {entry['scope']} |")
    return lines + ["", "</details>"]


def validate(data):
    arch, release = load(PLAN), load(RELEASE)
    require(data["schema"] == "wrp-module-map/1" and data["baseline"] == arch["design_version"]
            and data["release_revision"] == release["revision"], "review both baseline revisions")
    rows = data["components"]
    require(isinstance(rows, list) and all(isinstance(r, dict) for r in rows), "bad module list")
    one_each((r["id"] for r in rows), [*ORIGINAL, *SUPPORT], "module ids")
    contracts = load(CONTRACTS)
    one_each((r["id"] for r in contracts["modules"]), (r["id"] for r in rows), "functional contract ids")
    require(all(r["kind"] in contracts["kinds"] for r in contracts["modules"]), "unknown architecture kind")
    require(data.get("operation_review_version") == "wrp-operation-review/1-candidate",
            "unknown operation review version")
    contracts_by_id = {r["id"]: r for r in contracts["modules"]}
    cache = {}
    for row in rows:
        review_pairs(row, contracts_by_id[row["id"]], cache)
    checks = historical_checks()
    paired = pair_checks(load(PAIR))
    for row in rows:
        name = row["id"]
        expected = "WRP-" + ORIGINAL[name] if name in ORIGINAL else None
        require(row["proposal"] == expected, f"{name} proposal mapping")
        require(row["layer"] in LAYERS and row["status"] in STATUS, f"{name} invalid classification")
        for key in ("contract", "current", "gate"):
            require(isinstance(row[key], str) and row[key].strip(), f"{name} requires {key}")
        for key in LISTS:
            items = row[key]
            require(isinstance(items, list) and all(isinstance(v, str) and v.strip() for v in items)
                    and len(items) == len(set(items)), f"{name} invalid list {key}")
        require(bool(row["code"]) == (row["status"] != "design"), f"{name} implementation scope")
        for rel in row["code"]:
            local_file(rel)
        require(bool(row["physical"]) == (row["status"] == "physical")
                and set(row["physical"]) <= checks, f"{name} needs specific three-host evidence")
        cited = row.get("two_host", [])
        require(isinstance(cited, list) and len(cited) == len(set(cited))
                and set(cited) <= paired and (row["status"] != "pair" or cited)
                and (not cited or row["status"] != "design"), f"{name} invalid two-host evidence")
        for key in ("components", "interfaces"):
            require(row[key] and set(row[key]) <= {x["id"] for x in arch[key]}, f"{name} bad {key}")
    acyclic({r["id"]: r["requires"] for r in rows}, "module")
    for key in ("components", "interfaces"):
        require({x for row in rows for x in row[key]} == {x["id"] for x in arch[key]}, f"missing {key}")
    for key, plan, cases, refs in [
        ("architecture", arch, [x["id"] for x in arch["scenarios"]], "scenarios"),
        ("release", release, release["acceptance_scenarios"], "acceptance_scenarios"),
    ]:
        one_each((v for row in rows for v in row[key]), (r["id"] for r in plan["requirements"]), key)
        require(set(cases) == {x for r in plan["requirements"] for x in r[refs]}, f"unmapped {key} cases")
    graph = cargo_graph()
    represented = {p.split("/")[1] for r in rows for p in r["code"] if p.startswith(("crates/", "experiments/"))}
    require(graph.keys() <= represented, "review new workspace members")
    return graph


def downstream_work(requirements):
    """Count each dependent once, even if several paths lead to it."""
    graph = {}
    for item in requirements:
        name, needs = item["id"], item["depends_on"]
        require(isinstance(name, str) and name and name not in graph, "duplicate or invalid work ID")
        require(isinstance(needs, list) and all(isinstance(dep, str) for dep in needs)
                and len(needs) == len(set(needs)), f"{name} invalid release dependencies")
        graph[name] = needs
    acyclic(graph, "release")
    affected = {name: set() for name in graph}
    for child in reversed(tuple(TopologicalSorter(graph).static_order())):
        for parent in graph[child]:
            affected[parent].add(child)
            affected[parent].update(affected[child])
    return affected


def release_impact(rows, plan):
    owners = {key: row["id"] for row in rows for key in row["release"]}
    requirements = plan["requirements"]
    affected = downstream_work(requirements)
    identity, writes = affected["AUTH-001"], affected["WRITE-001"]
    lines = [
        "", "## 发布依赖与验证范围", "",
        f"按[发布清单](../../../{RELEASE})第 {plan['revision']} 版的依赖去重计算。"
        f"统一账户影响 {len(identity)} 项后续工作，严格写入影响 {len(writes)} 项。"
        f"两者共有 {len(identity & writes)} 项，合计影响 {len(identity | writes)} 个不同事项。"
        "数量不含自身，也不代表必须串行开发或已通过验收。", "",
        "每行列出直接前置项与所有直接、间接下游。试验状态沿用原清单。"
        "verified_scoped 表示已在限定范围内验证，candidate 表示仍待验证，"
        "blocked_external 表示缺少外部条件。REL-001 只跟踪发行工件，不包含所有产品验收。", "",
        "| 工作 | 牵头模块 | 试验状态 | 直接前置 | 下游数 | 下游工作 |",
        "|---|---|---|---|---:|---|",
    ]
    for item in requirements:
        name = item["id"]
        owner = owners[name]
        depends = ", ".join(item["depends_on"]) or "无"
        children = ", ".join(sorted(affected[name])) or "无"
        lines.append(f"| {name} | [{owner}](#wrp-{owner.lower()}) | {item['test_status']} | "
                     f"{depends} | {len(affected[name])} | {children} |")
    return lines


def render(data, graph):
    rows = data["components"]
    contracts = load(CONTRACTS)
    kinds = {r["id"]: contracts["kinds"][r["kind"]] for r in contracts["modules"]}
    reports = {"link": LINK, "account-assets": ACCOUNT_ASSETS}
    lines = [
        "# WRP 模块、代码与验收索引", "",
        "从 [模块设计](modules.md) 进入。此页由 `python tools/verify_module_map.py --write` 生成。",
        "调整职责时先修改[模块清单](../../../" + MAP + ")，再重建本页。", "",
        "目录同时索引功能模块、节点运行子系统、客户端库、运维工具与参考实例。"
        "它们具有不同架构类型，功能组也不等于部署拓扑。完整功能与组合流程见[功能契约](module-functions.md)。", "",
        "“仅设计”缺独立实现。“分散实现”有相关代码，尚无统一能力。“局部验证”限于已有局部测试。"
        "“部分两机”与“部分三机”限于下方列出的当前检查，不能当作整个模块、所有源码或独立运营者通过验收。"
        "工坊两机试验有三个进程，其中两个在同一台 Linux 主机。", "",
        "[六组基线对照](../../../" + COMPARISON + ")记录本机回环和三机私网的席位、程序摘要、"
        "主节点变化和逐项检查。[账户与资产联合试验](../../../" + ACCOUNT_ASSETS + ")另行记录三台物理机上的客户端。"
        "最新复验和完成边界集中在[验收说明](../acceptance.md)。各轮结论限于各自的源码、程序、成员、网络和故障模型。"
        "当前职责以[机器架构清单](../../../" + PLAN + ")、[模块映射](../../../" + MAP + ")及[发布计划](../../../" + RELEASE + ")为准。"
        "横向模块可以参与其他模块的验收。", "",
        "## 现有 Rust 工作区", "",
        "从各 Cargo.toml 读取无条件的本地运行依赖。Link 在独立工作区。", "",
        "| 包 | 直接依赖 |", "|---|---|",
    ]
    for name, dependencies in graph.items():
        rel = ("experiments/" if name == "wrp-link" else "crates/") + name
        lines.append(f"| [{name}](../../../{rel}/Cargo.toml) | {', '.join(sorted(dependencies)) or '无'} |")
    lines += ["", "## 建议的责任分工", "",
              "依赖列表示需要理解的逻辑契约，不规定进程、数据库或网络调用。", "",
              "| 提议 | 推荐名称 | 架构类型 | 证据范围 | 所需契约 | 关联组件及接口 | 牵头事项 |", "|---|---|---|---|---|---|---|"]
    for row in rows:
        name = row["id"]
        refs = " ".join(row["components"] + row["interfaces"])
        leads = " ".join(row["architecture"] + row["release"]) or "协作验收"
        lines.append(f"| {row['proposal'] or '补充'} | [WRP-{name}](#wrp-{name.lower()}) | "
                     f"{kinds[name]} | {STATUS[row['status']]} | {', '.join(row['requires']) or '无'} | {refs} | {leads} |")
    counts = review_counts(rows)
    lines += ["", "## 按角色核对操作实现", "",
              f"共有 {sum(counts.values())} 组角色与操作。同一接口在两个角色下分别核对。"
              "每项下方的折叠表列出源码、相关测试及其限制。", "",
              "| 依据 | 组合数 | 可以据此确认什么 |", "|---|---|---|",
              f"| 相关场景测试 | {counts['scenario']} | 有具名的 Rust 测试可核对具体行为。测试可能只覆盖候选操作的一部分 |",
              f"| 相关基础代码 | {counts['building_block']} | 找到了可复用的实现，但尚未关联到该角色下的操作场景 |",
              f"| 未定位实现 | {counts['unmapped']} | 尚无可引用的实现入口。先补充设计或实现，再补测试 |", "",
              "索引校验只确认引用存在且每组恰好登记一次。测试须另行运行，历史三机证据单列。"
              "这些数字不能当作完成比例或发布结论。"]
    remaining = [(row["id"], item) for row in rows for item in row["operation_review"]
                 if item["level"] != "scenario"]
    if remaining:
        lines += ["", "### 尚缺角色场景的操作", "",
                  "用 `wrp-trial plan --gaps` 可读取同一清单。已有局部场景的限制仍见各模块的下一项验收。", "",
                  "| 目录项与角色 | 候选操作 | 当前边界 |", "|---|---|---|"]
        for mid, item in remaining:
            operations = "、".join(f"`{op}`" for op in item["operations"])
            lines.append(f"| [{mid}](#wrp-{mid.lower()}) · `{item['role']}` | {operations} | {item['scope']} |")
    lines += release_impact(rows, load(RELEASE))
    for layer in LAYERS:
        lines += ["", "## " + layer]
        for row in rows:
            if row["layer"] != layer:
                continue
            lines += ["", "### WRP-" + row["id"], "", row["contract"], "",
                      "**当前边界**　" + row["current"], "",
                      "**下一项验收**　" + row["gate"]]
            if row["code"]:
                lines += ["", " · ".join(f"[`{rel}`](../../../{rel})" for rel in row["code"])]
            lines += render_operation_review(row)
            if row["physical"]:
                refs = [f"[`{case}`](../../../{reports.get(case.split('/')[0], COMPARISON)})"
                        for case in row["physical"]]
                lines += ["", "对应三机记录　" + " · ".join(refs)]
            if row.get("two_host"):
                refs = [f"[`{case}`](../../../{PAIR})" for case in row["two_host"]]
                lines += ["", "对应工坊两机记录　" + " · ".join(refs)]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the module index only")
    options = parser.parse_args()
    try:
        data = load(MAP)
        graph = validate(data)
        index = render(data, graph)
        if options.write:
            (ROOT / INDEX).write_text(index, encoding="utf8", newline="\n")
        require(local_file(INDEX).read_text(encoding="utf8") == index, "stale module index, rerun with --write")
    except (KeyError, OSError, TypeError, ValueError) as error:
        print(f"FAIL module map: {error}")
        return 1
    print(f"PASS structural traceability only: {len(data['components'])} catalog entries, "
          f"{len(graph) - 1} workspace members + Link, "
          f"{len(load(PLAN)['requirements'])} architecture and {len(load(RELEASE)['requirements'])} release items")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
