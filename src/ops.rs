use crate::diag::{Diag, Res};
use crate::value::{norm_bigint as norm, type_name, Value};
use num_bigint::BigInt;
use num_traits::{FromPrimitive, Signed, ToPrimitive, Zero};

/// 双后端共享的运算语义（树遍历与字节码 VM 必须同源——否则题集会测出两门语言）
pub fn arith(op: crate::ast::BinOp, a: Value, b: Value, line: usize) -> Res<Value> {
    use crate::ast::BinOp::*;
    use Value::*;
    // i64 快路径（D024 预留项，2026-10-25 落地）：小整数加减乘 checked 直算，零堆分配；
    // 溢出即升格大整数——语义与 BigInt 路径恒同，只快不减
    if let (Small(x), Small(y)) = (&a, &b) {
        let (x, y) = (*x, *y);
        match op {
            Add => {
                return Ok(match x.checked_add(y) {
                    Some(s) => Small(s),
                    None => norm(BigInt::from(x) + BigInt::from(y)),
                })
            }
            Sub => {
                return Ok(match x.checked_sub(y) {
                    Some(s) => Small(s),
                    None => norm(BigInt::from(x) - BigInt::from(y)),
                })
            }
            Mul => {
                return Ok(match x.checked_mul(y) {
                    Some(s) => Small(s),
                    None => norm(BigInt::from(x) * BigInt::from(y)),
                })
            }
            _ => {}
        }
    }
    // 混合小/大整数：统一升格后走通用路径
    let a = promote(a);
    let b = promote(b);
    if matches!(
        op,
        BitAnd | BitOr | Shl | Shr
    ) {
        // D229：位符号在求值层直落内置臂（builtins::call）——树端 eval 已拦截，
        // 此臂恒不可达（防御位——单一实现＝内置臂，ops 不重复位语义）
        unreachable!("位符号不经 arith——树端已拦截直落内置臂")
    }
    match op {
        Add => match (a, b) {
            (Int(x), Int(y)) => Ok(norm(x + y)),
            (Float(x), Float(y)) => Ok(Float(chk(x + y, line)?)),
            (Int(x), Float(y)) => Ok(Float(chk(big_to_f64(&x, line)? + y, line)?)),
            (Float(x), Int(y)) => Ok(Float(chk(x + big_to_f64(&y, line)?, line)?)),
            (Str(x), Str(y)) => {
                // v3b：唯一持有时原地拼接（Y04 的 O(n²) → 摊销 O(n)）；
                // 多别名（D043 别名语义）时 get_mut 失败 → 复制路径，别名持有者永不见变异
                let mut x = x;
                match Rc::get_mut(&mut x) {
                    Some(xm) => {
                        xm.push_str(y.as_str());
                        Ok(Str(x))
                    }
                    None => {
                        let mut ns = String::with_capacity(x.len() + y.len());
                        ns.push_str(x.as_str());
                        ns.push_str(y.as_str());
                        Ok(Str(Rc::new(ns)))
                    }
                }
            }
            (a, b) => Err(Diag::run(
                line,
                format!(
                    "+ 不能连接 {} 与 {}——文字混排请用模板槽",
                    type_name(&a),
                    type_name(&b)
                ),
            )),
        },
        Sub | Mul => {
            let sym = if op == Sub { "-" } else { "*" };
            match (a, b) {
                (Int(x), Int(y)) => Ok(norm(if op == Sub { x - y } else { x * y })),
                (Float(x), Float(y)) => {
                    Ok(Float(chk(if op == Sub { x - y } else { x * y }, line)?))
                }
                (Int(x), Float(y)) => Ok(Float(chk(
                    if op == Sub {
                        big_to_f64(&x, line)? - y
                    } else {
                        big_to_f64(&x, line)? * y
                    },
                    line,
                )?)),
                (Float(x), Int(y)) => Ok(Float(chk(
                    if op == Sub {
                        x - big_to_f64(&y, line)?
                    } else {
                        x * big_to_f64(&y, line)?
                    },
                    line,
                )?)),
                (a, b) => Err(Diag::run(
                    line,
                    format!(
                        "{} 只能用于数（{} 与 {}）",
                        sym,
                        type_name(&a),
                        type_name(&b)
                    ),
                )),
            }
        }
        Div => match (a, b) {
            (Int(x), Int(y)) => {
                if y.is_zero() {
                    return Err(Diag::run(line, "除以零"));
                }
                Ok(Float(chk(
                    big_to_f64(&x, line)? / big_to_f64(&y, line)?,
                    line,
                )?))
            }
            (Float(x), Float(y)) => {
                if y == 0.0 {
                    return Err(Diag::run(line, "除以零"));
                }
                Ok(Float(chk(x / y, line)?))
            }
            (Int(x), Float(y)) => {
                if y == 0.0 {
                    return Err(Diag::run(line, "除以零"));
                }
                Ok(Float(chk(big_to_f64(&x, line)? / y, line)?))
            }
            (Float(x), Int(y)) => {
                if y.is_zero() {
                    return Err(Diag::run(line, "除以零"));
                }
                Ok(Float(chk(x / big_to_f64(&y, line)?, line)?))
            }
            (a, b) => Err(Diag::run(
                line,
                format!("除法只能用于数（{} 与 {}）", type_name(&a), type_name(&b)),
            )),
        },
        IntDiv | Mod => match (a, b) {
            (Int(x), Int(y)) => {
                if y.is_zero() {
                    return Err(Diag::run(line, "除以零"));
                }
                let q = &x / &y;
                let r = &x % &y;
                let adjust = !r.is_zero() && (r.is_negative() != y.is_negative());
                if op == IntDiv {
                    Ok(norm(if adjust { q - 1 } else { q }))
                } else {
                    Ok(norm(if adjust { r + y } else { r }))
                }
            }
            (Float(x), Float(y)) => {
                if y == 0.0 {
                    return Err(Diag::run(line, "除以零"));
                }
                // D042 勘误批（2026-10-31）：// 溢出与 / 同判 die——floor(inf)=inf
                // 曾直通（语言恒无 inf/NaN，D042 铁文；取余臂数学上有界，chk 恒 noop）
                Ok(Float(chk(floor_op(op, x, y), line)?))
            }
            (Int(x), Float(y)) => {
                if y == 0.0 {
                    return Err(Diag::run(line, "除以零"));
                }
                Ok(Float(chk(floor_op(op, big_to_f64(&x, line)?, y), line)?))
            }
            (Float(x), Int(y)) => {
                if y.is_zero() {
                    return Err(Diag::run(line, "除以零"));
                }
                Ok(Float(chk(floor_op(op, x, big_to_f64(&y, line)?), line)?))
            }
            (a, b) => Err(Diag::run(
                line,
                format!(
                    "整除/取余只能用于数（{} 与 {}）",
                    type_name(&a),
                    type_name(&b)
                ),
            )),
        },
        Pow => pow(a, b, line),
        And | Or => unreachable!(),
        BitAnd | BitOr | Shl | Shr => {
            unreachable!("位符号不经 arith——树端已拦截直落内置臂（D229）")
        }
    }
}

pub fn pow(a: Value, b: Value, line: usize) -> Res<Value> {
    use Value::*;
    match (a, b) {
        (Int(base), Int(exp)) => {
            if exp.is_negative() {
                // M7：f64 快速幂倒数（与原生 rt_powf_int 同构同序，逐位一致）——
                // 旧 powf 路径退役（自举后无 libm）；|exp| 超 u64 → 显式 die
                let bf = big_to_f64(&base, line)?;
                return match (-&exp).to_u64() {
                    Some(eu) if eu <= (1u64 << 63) => Ok(Float(chk(1.0 / powf_int(bf, eu), line)?)),
                    _ => Err(Diag::run(line, "指数过大")),
                };
            }
            if base.is_zero() {
                return Ok(norm(if exp.is_zero() {
                    BigInt::from(1)
                } else {
                    BigInt::from(0)
                }));
            }
            if base == BigInt::from(1) {
                return Ok(norm(BigInt::from(1)));
            }
            if base == BigInt::from(-1) {
                let even = (&exp % 2u32).is_zero();
                return Ok(norm(if even {
                    BigInt::from(1)
                } else {
                    BigInt::from(-1)
                }));
            }
            let bits = base.bits();
            let exp_u = exp.to_u64().ok_or_else(|| Diag::run(line, "指数过大"))?;
            let est_digits = (bits as u128) * (exp_u as u128) / 4;
            if est_digits > 1_000_000 {
                return Err(Diag::run(line, "结果过大，建议拆步计算"));
            }
            let e32 = u32::try_from(exp_u).map_err(|_| Diag::run(line, "指数过大"))?;
            // S5-1 表征归一：域内结果回 Small（原生 rt_pow 同形——Cc::O 才升格；
            // 此前恒 Int(BigInt)，位运算等值敏感消费方会与原生分裂——围栏实锤）
            Ok(norm(base.pow(e32)))
        }
        (Int(base), Float(exp)) => powf_shared(big_to_f64(&base, line)?, exp, line),
        (Float(base), Int(exp)) => {
            if exp.is_negative() {
                match (-&exp).to_u64() {
                    Some(eu) if eu <= (1u64 << 63) => {
                        Ok(Float(chk(1.0 / powf_int(base, eu), line)?))
                    }
                    _ => Err(Diag::run(line, "指数过大")),
                }
            } else {
                match exp.to_u64() {
                    Some(eu) if eu <= (1u64 << 63) => Ok(Float(chk(powf_int(base, eu), line)?)),
                    _ => Err(Diag::run(line, "指数过大")),
                }
            }
        }
        (Float(base), Float(exp)) => powf_shared(base, exp, line),
        (a, b) => Err(Diag::run(
            line,
            format!("^ 只能用于数（{} 与 {}）", type_name(&a), type_name(&b)),
        )),
    }
}

/// M7：f64 二进制快速幂——三后端统一算法（与原生 rt_powf_int 同构同序，逐位一致；
/// 自举后无 libm 依赖——清偿 M5a「浮点乘方缓付」台账）
fn powf_int(mut base: f64, mut e: u64) -> f64 {
    let mut acc = 1.0;
    while e > 0 {
        if e & 1 == 1 {
            acc *= base;
        }
        base *= base;
        e >>= 1;
    }
    acc
}

/// 浮点乘方共享臂：整值指数走 powf_int（负→倒数）；非整值/超界 → 显式 die
///（语义收窄台账 D044：旧 powf 支持任意实指数——三后端一致与自举无 libm 优先；
/// 界 |exp| < 2^63——原生 cvttsd2si 安全域，与 Int 臂 |exp| ≤ 2^63 衔接无重叠域）
fn powf_shared(base: f64, exp: f64, line: usize) -> Res<Value> {
    if exp.is_finite() && exp.fract() == 0.0 {
        let mag = exp.abs();
        if mag < 9223372036854775808.0 {
            let r = powf_int(base, mag as u64);
            return Ok(Value::Float(chk(
                if exp < 0.0 { 1.0 / r } else { r },
                line,
            )?));
        }
        Err(Diag::run(line, "指数过大"))
    } else {
        Err(Diag::run(line, "浮点乘方：指数须为整数（非整指数缓付）"))
    }
}

/// 相等判定（D025 附则的单一事实源：== 与 含 同源）
/// 跨类型恒不等；空 参与比较报错（D037）；数组/字典逐元素深比较（防环、与插入序无关）；
/// 函数按同一性；整数与浮点按精确值比较（巨大整数不因换算溢出报错，恒为不等）。
pub fn eq(a: &Value, b: &Value, line: usize) -> Res<bool> {
    use Value::*;
    match (a, b) {
        (Null, _) | (_, Null) => Err(Diag::run(
            line,
            "空 不能参与比较——空 是「无结果」的记号，不是值；想判断有没有结果，请让函数交出真假（结果 真 / 结果 假）",
        )),
        (Small(x), Small(y)) => Ok(x == y),
        (Small(x), Int(y)) | (Int(y), Small(x)) => Ok(BigInt::from(*x) == *y),
        (Small(x), Float(y)) => Ok(int_eq_small_f64(*x, *y)),
        (Float(x), Small(y)) => Ok(int_eq_small_f64(*y, *x)),
        (Int(x), Int(y)) => Ok(x == y),
        (Float(x), Float(y)) => Ok(x == y),
        (Int(x), Float(y)) => Ok(int_eq_f64(x, *y)),
        (Float(x), Int(y)) => Ok(int_eq_f64(y, *x)),
        (Str(x), Str(y)) => Ok(x == y),
        (Bool(x), Bool(y)) => Ok(x == y),
        (Func(x), Func(y)) => Ok(Rc::ptr_eq(x, y)),
        (ByteFn(x), ByteFn(y)) => Ok(Rc::ptr_eq(x, y)),
        (Builtin(x), Builtin(y)) => Ok(x == y),
        (Array(_), Array(_)) | (Dict(_), Dict(_)) => deep_eq(a, b, line),
        _ => Ok(false),
    }
}

/// 小整数升格为大整数（混合形态统一走 BigInt 通用路径）
fn promote(v: Value) -> Value {
    match v {
        Value::Small(i) => Value::Int(BigInt::from(i)),
        v => v,
    }
}

/// 整数与浮点的精确相等：非整值浮点恒不等；整值精确换算后比对（不经 f64 往返、不报错）
fn int_eq_f64(x: &BigInt, y: f64) -> bool {
    if !y.is_finite() || y.trunc() != y {
        return false;
    }
    match BigInt::from_f64(y) {
        Some(n) => x == &n,
        None => false,
    }
}

/// 小整数对浮点的精确相等（统一走 cmp_i64_float：== 与 < <= > >= 同源；
/// 下界含 −2^63——曾用 |y|<2^63 严格守卫，致 MIN == −2^63.0 假而 <=/>= 真）
fn int_eq_small_f64(x: i64, y: f64) -> bool {
    y.is_finite() && cmp_i64_float(x, y) == std::cmp::Ordering::Equal
}

/// 容器深比较：显式栈迭代（结构再深也不吃 Rust 栈）+ 已访指针对集合
/// （互为别名的循环结构比较必须终止——2026-10-24 事故护栏文化）。
/// D102：路径深度上限 1000（与原生同判；环对由已访集拦下并判等，不计深度）。
const DEEP_EQ_MAX: usize = 1000;

fn deep_eq(a: &Value, b: &Value, line: usize) -> Res<bool> {
    let (pa, pb) = (container_ptr(a), container_ptr(b));
    if pa == pb {
        return Ok(true); // 别名即相等
    }
    let mut stack: Vec<(Value, Value, usize)> = vec![(a.clone(), b.clone(), 0)];
    let mut seen: HashSet<(usize, usize)> = HashSet::new();
    seen.insert((pa, pb));
    while let Some((ev, fv, depth)) = stack.pop() {
        if depth >= DEEP_EQ_MAX {
            return Err(Diag::run(
                line,
                format!("比较过深（上限 {} 层）", DEEP_EQ_MAX),
            ));
        }
        let unequal = match (&ev, &fv) {
            (Value::Array(p), Value::Array(q)) => {
                let (pv, qv) = (p.borrow(), q.borrow());
                if pv.len() != qv.len() {
                    return Ok(false);
                }
                let mut unequal = false;
                for (e, f) in pv.iter().zip(qv.iter()) {
                    if !pair_step(e, f, &mut stack, &mut seen, line, depth)? {
                        unequal = true;
                        break;
                    }
                }
                unequal
            }
            (Value::Dict(p), Value::Dict(q)) => {
                let (pv, qv) = (p.borrow(), q.borrow());
                if pv.len() != qv.len() {
                    return Ok(false);
                }
                let mut miss = false;
                'outer: for (k, e) in pv.entries.iter() {
                    let Some(f) = qv.get(k) else {
                        miss = true;
                        break 'outer;
                    };
                    if !pair_step(e, &f, &mut stack, &mut seen, line, depth)? {
                        miss = true;
                        break 'outer;
                    }
                }
                miss
            }
            _ => unreachable!("栈内只放同类容器对"),
        };
        if unequal {
            return Ok(false);
        }
    }
    Ok(true)
}

/// 单对元素：同类容器入栈待走（深度＋1），其余即判（eq 对标量不递归）
fn pair_step(
    e: &Value,
    f: &Value,
    stack: &mut Vec<(Value, Value, usize)>,
    seen: &mut HashSet<(usize, usize)>,
    line: usize,
    depth: usize,
) -> Res<bool> {
    let both_containers = matches!(
        (e, f),
        (Value::Array(_), Value::Array(_)) | (Value::Dict(_), Value::Dict(_))
    );
    if both_containers {
        let (pe, pf) = (container_ptr(e), container_ptr(f));
        if pe == pf {
            return Ok(true); // 别名即相等
        }
        if seen.insert((pe, pf)) {
            stack.push((e.clone(), f.clone(), depth + 1));
        }
        Ok(true)
    } else {
        eq(e, f, line)
    }
}

fn container_ptr(v: &Value) -> usize {
    match v {
        Value::Array(a) => Rc::as_ptr(a) as usize,
        Value::Dict(d) => Rc::as_ptr(d) as usize,
        _ => unreachable!("只对容器取指针"),
    }
}

pub fn cmp(op: crate::ast::CmpOp, a: &Value, b: &Value, line: usize) -> Res<bool> {
    use crate::ast::CmpOp::*;
    use std::cmp::Ordering::*;
    use Value::*;
    if matches!(op, Eq) {
        return eq(a, b, line);
    }
    if matches!(op, Ne) {
        return Ok(!eq(a, b, line)?);
    }
    if matches!(a, Null) || matches!(b, Null) {
        return Err(Diag::run(
            line,
            "空 不能参与比较——空 是「无结果」的记号，不是值；想判断有没有结果，请让函数交出真假（结果 真 / 结果 假）",
        ));
    }
    // i64 快路径：小整数排序比较零分配
    if let (Value::Small(x), Value::Small(y)) = (a, b) {
        use std::cmp::Ordering::*;
        let ord = x.cmp(y);
        return Ok(match op {
            Lt => ord == Less,
            Le => ord != Greater,
            Gt => ord == Greater,
            Ge => ord != Less,
            Eq | Ne => unreachable!(),
        });
    }
    let ord = match (a, b) {
        (Int(x), Int(y)) => x.cmp(y),
        (Str(x), Str(y)) => x.cmp(y),
        (Small(x), Int(y)) => BigInt::from(*x).cmp(y),
        (Int(x), Small(y)) => x.cmp(&BigInt::from(*y)),
        // A5-B：整数×浮点大小比较**精确**（不把整数舍入到 f64、不因超界 die）
        (Small(x), Float(y)) => cmp_i64_float(*x, *y),
        (Float(x), Small(y)) => cmp_i64_float(*y, *x).reverse(),
        (Int(x), Float(y)) => cmp_big_float(x, *y),
        (Float(x), Int(y)) => cmp_big_float(y, *x).reverse(),
        (Float(x), Float(y)) => f64cmp(*x, *y),
        (Bool(_), Bool(_)) => return Err(Diag::run(line, "真假值只能判相等")),
        (Array(_), Array(_)) => return Err(Diag::run(line, "数组之间只能判相等")),
        (Dict(_), Dict(_)) => return Err(Diag::run(line, "字典之间只能判相等")),
        (x, y) => {
            return Err(Diag::run(
                line,
                format!("{} 与 {} 不能比大小", type_name(x), type_name(y)),
            ))
        }
    };
    Ok(match op {
        Lt => ord == Less,
        Le => ord != Greater,
        Gt => ord == Greater,
        Ge => ord != Less,
        Eq | Ne => unreachable!(),
    })
}

/// 排序比较（D108：第 42 对内置 排序/sort）：运算符比较的全序形——返回 Ordering
/// 而非布尔；分派与诊断文案与 ops::cmp 排序臂逐字同源（数按数值序——INT/FLT/BIG
/// 混合精确序 cmp_i64_float/cmp_big_float、文字码点序、其余组合 die 同文）。
/// 稳定插入排序的键比较单一事实源（D048：稳定＋数按数值序＋混合类型比较报错）。
pub fn order(a: &Value, b: &Value, line: usize) -> Res<std::cmp::Ordering> {
    use Value::*;
    if matches!(a, Null) || matches!(b, Null) {
        return Err(Diag::run(
            line,
            "空 不能参与比较——空 是「无结果」的记号，不是值；想判断有没有结果，请让函数交出真假（结果 真 / 结果 假）",
        ));
    }
    if let (Small(x), Small(y)) = (a, b) {
        return Ok(x.cmp(y));
    }
    let ord = match (a, b) {
        (Int(x), Int(y)) => x.cmp(y),
        (Str(x), Str(y)) => x.cmp(y),
        (Small(x), Int(y)) => BigInt::from(*x).cmp(y),
        (Int(x), Small(y)) => x.cmp(&BigInt::from(*y)),
        (Small(x), Float(y)) => cmp_i64_float(*x, *y),
        (Float(x), Small(y)) => cmp_i64_float(*y, *x).reverse(),
        (Int(x), Float(y)) => cmp_big_float(x, *y),
        (Float(x), Int(y)) => cmp_big_float(y, *x).reverse(),
        (Float(x), Float(y)) => f64cmp(*x, *y),
        (Bool(_), Bool(_)) => return Err(Diag::run(line, "真假值只能判相等")),
        (Array(_), Array(_)) => return Err(Diag::run(line, "数组之间只能判相等")),
        (Dict(_), Dict(_)) => return Err(Diag::run(line, "字典之间只能判相等")),
        (x, y) => {
            return Err(Diag::run(
                line,
                format!("{} 与 {} 不能比大小", type_name(x), type_name(y)),
            ))
        }
    };
    Ok(ord)
}

/// 严格布尔（D025）：控制流条件专用
pub fn as_bool(v: Value, line: usize, kw: &str) -> Res<bool> {
    match v {
        Value::Bool(b) => Ok(b),
        v => Err(Diag::run(
            line,
            format!(
                "{} 的条件必须是真假值（得到 {}）——你是不是想写 长度(x) > 0？",
                kw,
                type_name(&v)
            ),
        )),
    }
}

use std::collections::HashSet;
use std::rc::Rc;

fn f64cmp(a: f64, b: f64) -> std::cmp::Ordering {
    a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal)
}

/// 大整数与浮点的**精确**排序（A5-B）：float 拆成 m·2^e（二进制有理数），与 BigInt
/// 通约后比较——不把整数舍入到 f64、不因超界 die。
/// 参照 CPython「No Silent Precision Sacrifices」（int/float 混合比较不做隐式转换）
/// 与语言铁律「任意精度整数——溢出从语言中消失」：`2^60+1 == 2.0^60` 假时
/// 大小比较也须同判（曾 `<=`/`>=` 走 f64 舍入，与 `==` 分裂）。
/// 原生端 rt_cmp_big_f64 与本函数同判（位长分流＋to_i64 精确形，逐位对齐）。
fn cmp_big_float(x: &BigInt, y: f64) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    if y.is_nan() {
        return Equal; // 语言无 NaN（浮点结果恒有限）——防御位与 f64cmp 同判
    }
    if y == f64::INFINITY {
        return Less;
    }
    if y == f64::NEG_INFINITY {
        return Greater;
    }
    let bits = y.to_bits();
    let neg = (bits >> 63) == 1;
    let eb = ((bits >> 52) & 0x7ff) as i32;
    let fr = bits & ((1u64 << 52) - 1);
    // 正规：m = 1.尾数（隐位）·2^52、e = 场−1075；次正规：m = 尾数、e = −1074
    let (m, e) = if eb == 0 {
        (fr, -1074i32)
    } else {
        (fr | (1u64 << 52), eb - 1075)
    };
    if m == 0 {
        return x.cmp(&BigInt::from(0)); // ±0
    }
    let xneg = x.sign() == num_bigint::Sign::Minus;
    if xneg != neg {
        return if xneg { Less } else { Greater }; // 异号：负者恒小
    }
    let xa = if xneg { -x.clone() } else { x.clone() };
    let ma = BigInt::from(m);
    let ord = if e >= 0 {
        xa.cmp(&(ma << (e as usize))) // f 整值：|x| 与 m·2^e 直比
    } else {
        (xa << ((-e) as usize)).cmp(&ma) // 通约：|x|·2^(−e) 与 m
    };
    if xneg {
        ord.reverse()
    } else {
        ord
    }
}

/// 小整数与浮点的**精确**排序（A5-B）：|f| ≥ 2^63 按域界直判；域内截断取整后
/// 先比整值、再以小数部分定序（|t| 为 f64 得来，cvtsi2sd 回写恒精确）。
fn cmp_i64_float(x: i64, y: f64) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    if y.is_nan() {
        return Equal;
    }
    if y == f64::INFINITY {
        return Less;
    }
    if y == f64::NEG_INFINITY {
        return Greater;
    }
    const TWO63: f64 = 9223372036854775808.0; // 2^63
    if y >= TWO63 {
        return Less; // x ≤ 2^63−1 < f
    }
    if y < -TWO63 {
        return Greater; // x ≥ −2^63 > f
    }
    let t = y.trunc();
    let ti = t as i64; // |t| ≤ 2^63 域内（−2^63 可表示）
    match x.cmp(&ti) {
        Equal => {
            if y > t {
                Less // x = trunc(f) < f（f 正非整值）
            } else if y < t {
                Greater // x = trunc(f) > f（f 负非整值）
            } else {
                Equal
            }
        }
        o => o,
    }
}

pub fn big_to_f64(x: &BigInt, line: usize) -> Res<f64> {
    let f = x.to_f64().unwrap_or(f64::INFINITY);
    if f.is_infinite() {
        return Err(Diag::run(line, "数值过大，超出浮点范围"));
    }
    Ok(f)
}

fn chk(f: f64, line: usize) -> Res<f64> {
    if f.is_finite() {
        Ok(f)
    } else {
        Err(Diag::run(line, "浮点结果溢出"))
    }
}

pub(crate) fn floor_op(op: crate::ast::BinOp, x: f64, y: f64) -> f64 {
    if op == crate::ast::BinOp::IntDiv {
        (x / y).floor()
    } else {
        let mut r = x % y;
        if r != 0.0 && (r < 0.0) != (y < 0.0) {
            r += y;
        }
        r
    }
}

/// 下标归一（D320）：树遍历与字节码 VM 的**单一事实源**。
///
/// 收敛前两处逐字重复各写一份（`interp::Interp::norm_index` / `vm::norm_index`），
/// 且 tree 侧的 i64 分支要先转 BigInt 再走慢路径。重复即分歧温床：任何一处改了
/// 归一规则或越界文案，另一处不会跟，只有题集能偶然抓到。此后只改这里。
///
/// 语义：负下标从尾计；越界即 die；大整数无法进 i64 时按越界处理，
/// 但诊断保留 BigInt 原文，不再伪造 i64::MAX（D326）。
pub fn norm_index(i: &BigInt, len: usize, line: usize) -> Res<usize> {
    let Some(is) = i.to_i64() else {
        return Err(Diag::run(
            line,
            format!("数组下标越界：{}（长度 {}）", i, len),
        ));
    };
    let idx = if is < 0 { len as i64 + is } else { is };
    if idx < 0 || idx >= len as i64 {
        return Err(Diag::run(
            line,
            format!("数组下标越界：{}（长度 {}）", is, len),
        ));
    }
    Ok(idx as usize)
}

/// i64 快路径（D320）：与 `norm_index` 语义恒同，只免一次 BigInt 装箱。
/// tree 侧原先对 `Small` 下标先 `BigInt::from` 再走慢路径，此路让两后端同快。
pub fn norm_index_i64(i: i64, len: usize, line: usize) -> Res<usize> {
    let idx = if i < 0 { len as i64 + i } else { i };
    if idx < 0 || idx >= len as i64 {
        return Err(Diag::run(
            line,
            format!("数组下标越界：{}（长度 {}）", i, len),
        ));
    }
    Ok(idx as usize)
}

// ── 下标错误文案（D320）：宿主侧单一事实源 ──────────────────────────────
//
// 收敛前三处各写一份（tree 的 `Tgt` 版、tree 的 `Value` 版、VM），其中 `Tgt` 版把
// 类型名**硬编码**成「文字」「数」——靠「Key 只有两种」这一隐含前提成立，Key 一旦
// 扩展就静默分叉。文案逐字冻结（题集钉住），此处只做去重，不改一字。
// 原生/A64 侧文案由机器码各自拼装且带来源前缀（`原生运行时：`），另有行为闸兜底。
//
// 实现纪律：`Diag::run` 的第一实参**必须是完整文案字面量**——D107 码表锚靠
// 「首字面量 → classify」判覆盖，拼接模板（`"{}，得到 {}"`）会让它落到 OTHER。

/// 读路径：`数组下标需要整数，得到 <类型名>`
pub fn err_idx_int(line: usize, got: &str) -> Diag {
    Diag::run(line, format!("数组下标需要整数，得到 {}", got))
}

/// 读路径：`字典的键需要是文字，得到 <类型名>`
pub fn err_key_text(line: usize, got: &str) -> Diag {
    Diag::run(line, format!("字典的键需要是文字，得到 {}", got))
}

/// 读路径：`只有数组/字典能下标，得到 <类型名>`
pub fn err_only_idx(line: usize, got: &str) -> Diag {
    Diag::run(line, format!("只有数组/字典能下标，得到 {}", got))
}

/// 两路径共用：`字典没有键：<键>`
pub fn err_dict_missing(line: usize, k: &str) -> Diag {
    Diag::run(line, format!("字典没有键：{}", k))
}

/// 写路径：`数组下标需要整数`（无「得到」尾）
pub fn err_idx_int_set(line: usize) -> Diag {
    Diag::run(line, "数组下标需要整数")
}

/// 写路径：`字典的键需要文字`（注意与读路径「需要**是**文字」差一字，冻结原文）
pub fn err_key_text_set(line: usize) -> Diag {
    Diag::run(line, "字典的键需要文字")
}

/// 写路径：`只有数组/字典能下标赋值`
pub fn err_only_idx_set(line: usize) -> Diag {
    Diag::run(line, "只有数组/字典能下标赋值")
}

#[cfg(test)]
mod d326_tests {
    use super::*;

    #[test]
    fn d326_big_index_msg_keeps_value() {
        // D326：超出 i64 的下标不再被 unwrap_or(i64::MAX) 吞掉原值；
        // 正负两向都须把 BigInt 十进制原文带进诊断。
        let big = BigInt::parse_bytes(b"1267650600228229401496703205376", 10).unwrap();
        let pos = norm_index(&big, 3, 7).unwrap_err().to_string();
        assert!(
            pos.contains("数组下标越界：1267650600228229401496703205376（长度 3）"),
            "{pos}"
        );
        let neg = -big;
        let neg_msg = norm_index(&neg, 3, 7).unwrap_err().to_string();
        assert!(
            neg_msg.contains("数组下标越界：-1267650600228229401496703205376（长度 3）"),
            "{neg_msg}"
        );
    }
}
