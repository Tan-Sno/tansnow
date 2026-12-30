use crate::diag::{Diag, Res};
use std::cmp::Ordering;
use crate::value::{norm_bigint as norm, type_name, Value};
use num_bigint::{BigInt, BigUint};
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
                // D395：整数真除按精确商正确舍入（曾两端先各自转 f64 再相除——双舍入）
                Ok(Float(int_true_div(&x, &y, line)?))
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
                // M7：f64 快速幂（与原生 rt_powf_int 同构同序，逐位一致）——
                // 旧 powf 路径退役（自举后无 libm）；|exp| 超 u64 → 显式 die
                // D393：负指数走 powf_neg（全幅幂上溢时改走半指数）——不再「全幅幂取倒数」
                let bf = big_to_f64(&base, line)?;
                return match (-&exp).to_u64() {
                    Some(eu) if eu <= (1u64 << 63) => Ok(Float(chk(powf_neg(bf, eu), line)?)),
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
                    Some(eu) if eu <= (1u64 << 63) => Ok(Float(chk(powf_neg(base, eu), line)?)),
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

/// 负整数指数的 f64 乘方（D393）——三后端统一算法（与原生 rt_powf_neg／A64
/// bg_powf_neg 同构同序，逐位一致；e ≥ 1）。
///
/// 曾于各调用点写「powf_int 全幅幂、再取倒数」：底的 e 次幂先于倒数上溢成 inf，
/// 倒数得 0——`2.0 ^ -1074`、`10.0 ^ -310` 这类本可表示的次正规结果被静默归零
/// （Python 得 5e-324、约 1e-310）。今：
/// - r=powf_int(base,e) 有限 → 仍取 `1.0/r`（既有负指数结果逐位不变；|base|<1 时
///   r 下溢为 0 → 1.0/0 = inf，调用方 chk 判「浮点结果溢出」——与真值上溢同判）；
/// - r 上溢（只可能是 |base|>1，真值 < 1）→ 看半指数 h=e>>1：h 次幂也上溢 ⟹
///   真值 ≤ DBL_MAX^(−2) ≪ 2^(−1075)，按「底负且 e 奇」取带符零；否则
///   `p = 1.0/powf_int(base,h)`、`p*p / powf_int(base, e&1)`——各步皆在正常数域，
///   底为 2 的幂时逐步精确（Python 对拍：次正规域逐位同）。
///
/// 不递归：曾拟「上溢即对半拆指数递归」，但 e→2^63 时每层裂成两个同构子问题，
/// 调用数随层数指数增长（`2 ^ (0 - 9223372036854775808)` 围栏当场燃料耗尽）。
fn powf_neg(base: f64, e: u64) -> f64 {
    let r = powf_int(base, e);
    if r.is_finite() {
        1.0 / r
    } else {
        let h = powf_int(base, e >> 1);
        if h.is_finite() {
            let p = 1.0 / h;
            p * p / powf_int(base, e & 1)
        } else if e & 1 == 1 && base.is_sign_negative() {
            -0.0
        } else {
            0.0
        }
    }
}

/// 浮点乘方共享臂：整值指数走 powf_int（负→powf_neg，D393）；非整值/超界 → 显式 die
///（语义收窄台账 D044：旧 powf 支持任意实指数——三后端一致与自举无 libm 优先；
/// 界 |exp| < 2^63——原生 cvttsd2si 安全域，与 Int 臂 |exp| ≤ 2^63 衔接无重叠域）
fn powf_shared(base: f64, exp: f64, line: usize) -> Res<Value> {
    if exp.is_finite() && exp.fract() == 0.0 {
        let mag = exp.abs();
        if mag < 9223372036854775808.0 {
            let r = if exp < 0.0 {
                powf_neg(base, mag as u64)
            } else {
                powf_int(base, mag as u64)
            };
            return Ok(Value::Float(chk(r, line)?));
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

/// 整数真除的精确舍入（D395）——树与 VM 共用；原生 rt_div_exact／A64 bg_div_exact
/// 同构同序（蓝本 CPython long_true_divide 的语义：按精确商半偶舍入到最近 f64）。
///
/// 曾做 `big_to_f64(x) / big_to_f64(y)`——两端先各自舍入到 f64 再相除（双舍入），
/// `9007199254740993 / 3` 得 3002399751580330.5（应 3002399751580331）；两端越出
/// f64 域时还会先报「数值过大」（`2^1100 / 2^1100` 本应得 1.0）。今：
/// - 双方位数 ≤ 53 ⇒ 两端可被 f64 精确表示，IEEE 除法本身即正确舍入——走快路
///   （小整数真除的常态，免大数路径）；
/// - 否则取幅值 A、B，e = floor(log2(A/B))：先取位长差 e0 = bits(A) − bits(B)，
///   `A<<max(0,−e0) < B<<max(0,e0)` 则 e = e0 − 1；e ≥ 1024 → 「浮点结果溢出」；
///   e < −1075 → ±0（不足最小次正规之半）；e < −1022（次正规）取
///   `divmod(A<<1074, B)`；e ≤ 52 取 `divmod(A<<(52−e), B)`；否则取
///   `divmod(A, B<<(e−52))`——商恒落 53 位格点；以「2×余数 对 有效除数」半偶舍入
///   （须比缩放后的有效除数——曾误比原除数致半格并列舍到奇数）；进位到 2^53 时
///   e 加一（再越 1024 即溢出）。
///
/// 对拍：CPython `int / int`（本身正确舍入）——5454 案逐位同（2 的幂邻域、半格
/// 并列、次正规与上溢边界、4000 组随机大数）；`d395_tests` 钉其中 74 案的位形。
pub(crate) fn int_true_div(a: &BigInt, b: &BigInt, line: usize) -> Res<f64> {
    if a.bits() <= 53 && b.bits() <= 53 {
        // unwrap：位数 ≤ 53 的整数必可被 f64 精确表示
        return Ok(a.to_f64().unwrap() / b.to_f64().unwrap());
    }
    let neg = a.is_negative() != b.is_negative();
    let sign_bit = u64::from(neg) << 63;
    if a.is_zero() {
        return Ok(f64::from_bits(sign_bit));
    }
    let (x, y) = (a.magnitude(), b.magnitude());
    let mut e = x.bits() as i64 - y.bits() as i64;
    let below = if e >= 0 {
        *x < (y << e as usize)
    } else {
        (x << (-e) as usize) < *y
    };
    if below {
        e -= 1;
    }
    if e >= 1024 {
        return Err(Diag::run(line, "浮点结果溢出"));
    }
    if e < -1075 {
        return Ok(f64::from_bits(sign_bit));
    }
    // q：格点商（至多 53 位）；r：余数；d：有效除数；半偶＝「2r 对 d」
    let round = |q: &BigUint, r: &BigUint, d: &BigUint| -> u64 {
        let mut qv = q.to_u64().expect("商至多 53 位");
        match (r << 1usize).cmp(d) {
            Ordering::Greater => qv += 1,
            Ordering::Equal => qv += qv & 1,
            Ordering::Less => {}
        }
        qv
    };
    let (qv, subnormal) = if e < -1022 {
        let num = x << 1074usize;
        (round(&(&num / y), &(&num % y), y), true)
    } else if e <= 52 {
        let num = x << (52 - e) as usize;
        (round(&(&num / y), &(&num % y), y), false)
    } else {
        let d = y << (e - 52) as usize;
        (round(&(x / &d), &(x % &d), &d), false)
    };
    let bits = if subnormal {
        sign_bit | qv
    } else {
        let (qv, e) = if qv == 1u64 << 53 {
            (1u64 << 52, e + 1)
        } else {
            (qv, e)
        };
        if e >= 1024 {
            return Err(Diag::run(line, "浮点结果溢出"));
        }
        sign_bit | (((e + 1023) as u64) << 52) | (qv - (1u64 << 52))
    };
    Ok(f64::from_bits(bits))
}

/// 浮点整除 `//`（D394）——三后端统一算法（与原生 rt_floordiv／A64 bg_floordiv 同构
/// 同序，逐位一致；蓝本＝CPython `_float_div_mod`／`float_floor_div`）。
///
/// 曾只做 `(x / y).floor()`：商的浮点近似落在整值的错侧——`1.0 // 0.1` 得 10
/// （Python 9.0：0.1 的双精度值略大于 1/10，十个相加越过 1.0）、`4.2 // 0.1` 得 42
/// （Python 41.0）。今：m=fmod(x,y)；div=(x−m)/y；m≠0 且 sign(m)≠sign(y) →
/// div−=1.0；div≠0 → floor(div)，再「div−floor(div) > 0.5 → +1.0」吸附（贴着整值
/// 的近似商拉回）；div==0 → copysign(0, x/y)。各步次序与 CPython 逐句同（先除、
/// 后减 1）。div 上溢得 inf 时 floor(inf)=inf、inf−inf=NaN 不吸附 → 交调用方 chk。
pub(crate) fn float_floor_div(x: f64, y: f64) -> f64 {
    let m = x % y;
    let mut div = (x - m) / y;
    if m != 0.0 && (y < 0.0) != (m < 0.0) {
        div -= 1.0;
    }
    if div != 0.0 {
        let fd = div.floor();
        if div - fd > 0.5 {
            fd + 1.0
        } else {
            fd
        }
    } else {
        (0.0f64).copysign(x / y)
    }
}

pub(crate) fn floor_op(op: crate::ast::BinOp, x: f64, y: f64) -> f64 {
    if op == crate::ast::BinOp::IntDiv {
        float_floor_div(x, y)
    } else {
        // D396：结果为 ±0 时取**除数**的符号（CPython `float_rem`：mod 为零 →
        // `copysign(0, wx)`）。曾原样返回 IEEE fmod 的零——符号随被除数：
        // `保留(4.0 % -2.0, 1)` 得 `0.0`（CPython `-0.0`）、`保留(-4.0 % 2.0, 1)` 得 `-0.0`。
        // `r == 0.0` 对 ±0 皆真、对 NaN 假——NaN 仍走原路。非零分支与调整次序不变。
        let r = x % y;
        if r == 0.0 {
            (0.0f64).copysign(y)
        } else if (r < 0.0) != (y < 0.0) {
            r + y
        } else {
            r
        }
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

#[cfg(test)]
mod d393_tests {
    use super::*;

    /// 位距（同号区内的 ulp 数）
    fn ulps(a: f64, b: f64) -> u64 {
        a.to_bits().abs_diff(b.to_bits())
    }

    /// D393：负指数乘方的次正规域——全幅幂上溢时改走半指数。期望值＝Python
    /// 对拍结果的最短往返字面（独立数据面）：`2.0**-1074 == 5e-324`、
    /// `10.0**-310 == 1e-310`、`7.0**-382 == 1.5e-323`…次正规域逐位同。
    /// 修前 `1.0 / powf_int(2.0, 1074)` 得 `1.0/inf = 0.0`。
    #[test]
    fn d393_powf_neg_subnormal_domain() {
        assert_eq!(powf_neg(2.0, 1074).to_bits(), 1); // 5e-324：最小次正规
        assert_eq!(powf_neg(2.0, 1073), 1e-323);
        assert_eq!(powf_neg(-2.0, 1073), -1e-323); // 负底奇指数保号
        assert_eq!(powf_neg(-2.0, 1074), 5e-324); // 偶指数为正
        assert_eq!(powf_neg(2.0, 1075).to_bits(), 0); // 半格 ties-to-even → +0（Python 同）
        assert_eq!(powf_neg(2.0, 1076).to_bits(), 0);
        assert_eq!(powf_neg(10.0, 310), 1e-310); // 曾归零（10^310 上溢成 inf）
        assert_eq!(powf_neg(1.5, 1800), 1.0857597e-317);
        assert_eq!(powf_neg(-1.5, 1801), -7.2384e-318);
        assert_eq!(powf_neg(7.0, 382), 1.5e-323);
        assert_eq!(powf_neg(1e10, 31), 1e-310);
        assert_eq!(powf_neg(1e10, 32), 1e-320);
        // 底 2^512（位形精确）：(2^512)^(−2) = 2^(−1024)——次正规上沿附近亦逐步精确
        assert_eq!(powf_neg(1.3407807929942597e154, 2), 5.562684646268003e-309);
        assert_eq!(powf_neg(1e300, 2), 0.0); // 1e-600 → 0
        assert_eq!(powf_neg(3.0, 682), 0.0);
        assert_eq!(powf_neg(2.0, 1), 0.5);
    }

    /// D393：半指数也上溢 ⟹ 真值 ≤ DBL_MAX^(−2) ⟹ 带符零；指数上界 2^63 须即刻
    /// 返回——曾拟的「上溢即递归拆半」在此裂成 2^54 个同构叶子。
    #[test]
    fn d393_powf_neg_underflow_zero_and_huge_exponent() {
        assert_eq!(powf_neg(2.0, 1 << 63).to_bits(), 0);
        assert_eq!(powf_neg(-2.0, 1 << 63).to_bits(), 0); // 偶指数 → +0
        assert_eq!(powf_neg(-2.0, (1 << 62) | 1).to_bits(), 1 << 63); // 负底奇指数 → −0
        assert_eq!(powf_neg(-3.0, 1 << 63).to_bits(), 0);
        // 半指数有限的非巨指数：底 ±1e300、e=3 → ±1e-900 → 带符零
        assert_eq!(powf_neg(1e300, 3).to_bits(), 0);
        assert_eq!(powf_neg(-1e300, 3).to_bits(), 1 << 63);
    }

    /// D393：非 2 的幂底——与 Python 正确舍入值的偏差不超过 powf_int 按平方快速幂
    /// 的固有误差量级（相对约 1e-13；`^` 自 M7 起即非正确舍入，本条不另立精度目标）。
    #[test]
    fn d393_powf_neg_matches_python_within_powf_int_error() {
        for (base, e, py) in [
            (1.1, 2000u64, 1.6391914629266061e-83),
            (1.06, 400, 7.544907054655789e-11),
        ] {
            let r = powf_neg(base, e);
            assert!(
                ulps(r, py) <= 300,
                "{base} ^ -{e}：{r:e} 对 Python {py:e}（{} ulps）",
                ulps(r, py)
            );
        }
    }

    /// D393：全幅幂有限即走原路——既有负指数结果逐位不变（修只在旧路出 inf 处生效）。
    #[test]
    fn d393_powf_neg_finite_path_unchanged() {
        for base in [2.0, 0.5, 3.0, -1.5, 10.0, -0.25, 1.0, 1e-300] {
            for e in 1u64..=80 {
                let r = powf_int(base, e);
                if r.is_finite() {
                    assert_eq!(
                        powf_neg(base, e).to_bits(),
                        (1.0 / r).to_bits(),
                        "base={base} e={e}"
                    );
                }
            }
        }
    }

    /// D393：|base|<1 的负指数真值上溢——幂下溢为 0、倒数得 inf，pow 的 chk 判溢出
    /// （修前修后同判；0^(-1) 同位）。
    #[test]
    fn d393_powf_neg_true_overflow_still_dies() {
        assert!(powf_neg(0.5, 2000).is_infinite());
        assert!(powf_neg(1e-300, 2).is_infinite());
        let msg = |a: Value, b: Value| pow(a, b, 3).err().map(|d| d.to_string());
        let flt = |a: Value, b: Value| match pow(a, b, 3) {
            Ok(Value::Float(f)) => Some(f),
            Ok(_) => panic!("pow 应得 Float"),
            Err(d) => panic!("{d}"),
        };
        assert_eq!(
            msg(Value::Int(0.into()), Value::Int((-1).into())),
            Some("运行时错误：浮点结果溢出（第 3 行）".to_string())
        );
        // 指数幅值上界 2^63（已验域）：±1 底仍得 ±1（拆半递归深 63 亦到得了底）
        assert_eq!(flt(Value::Int(1.into()), Value::Int(i64::MIN.into())), Some(1.0));
        assert_eq!(flt(Value::Float(-1.0), Value::Int((-(1i64 << 62)).into())), Some(1.0));
    }
}
#[cfg(test)]
mod d394_tests {
    use super::*;

    /// D394：浮点 `//` 的靶点——Python 对拍（最短往返字面）。修前 `(x/y).floor()`：
    /// `1.0 // 0.1` 得 10、`4.2 // 0.1` 得 42、`-1.0 // 0.1` 得 -9。
    #[test]
    fn d394_float_floor_div_python_pins() {
        assert_eq!(float_floor_div(1.0, 0.1), 9.0);
        assert_eq!(float_floor_div(-1.0, 0.1), -10.0);
        assert_eq!(float_floor_div(1.0, -0.1), -10.0);
        assert_eq!(float_floor_div(-1.0, -0.1), 9.0);
        assert_eq!(float_floor_div(4.2, 0.1), 41.0);
        assert_eq!(float_floor_div(0.7, 0.1), 6.0);
        assert_eq!(float_floor_div(0.3, 0.1), 2.0);
        assert_eq!(float_floor_div(7.5, 2.0), 3.0);
        assert_eq!(float_floor_div(-7.5, 2.0), -4.0);
        assert_eq!(float_floor_div(7.5, -2.0), -4.0);
        assert_eq!(float_floor_div(-7.5, -2.0), 3.0);
        assert_eq!(float_floor_div(5e-324, 5e-324), 1.0); // 次正规整除
        assert_eq!(float_floor_div(1e-323, 5e-324), 2.0);
        assert_eq!(float_floor_div(1e16, 3.0), 3333333333333333.0);
        assert_eq!(float_floor_div(-1e16, 3.0), -3333333333333335.0);
        // 近似商落在整值错侧不足半格——Python 同此「怪值」（CPython 逐位跟随，不另发明）
        assert_eq!(float_floor_div(-1e-300, 1e-308), -100000001.0);
        assert_eq!(float_floor_div(1e308, 1e300), 99999999.0);
        assert_eq!(float_floor_div(2.2250738585072014e-308, 1e-310), 222.0);
        // div==±0 → 零的符号随 x/y（copysign）
        assert_eq!(float_floor_div(0.0, -5.0).to_bits(), 1 << 63);
        assert_eq!(float_floor_div(0.0, 5.0).to_bits(), 0);
        assert_eq!(float_floor_div(-0.0, 5.0).to_bits(), 1 << 63);
        // 商上溢 → inf（调用方 chk 判溢出——D042）
        assert!(float_floor_div(1.0, 5e-324).is_infinite());
        assert_eq!(
            float_floor_div(1e308, 1e-308).to_bits(),
            0x7FF0_0000_0000_0000
        );
    }

    /// D394：位形级对拍表——Python `x // y` 的结果位形（55 组靶点＋78 组确定性
    /// 伪随机，独立数据面）。三端任何一端改动运算次序即在此红。
    #[test]
    fn d394_float_floor_div_python_table() {
        let table: &[(u64, u64, u64)] = &[
        (0x3ff0000000000000, 0x3fb999999999999a, 0x4022000000000000),
        (0xbff0000000000000, 0x3fb999999999999a, 0xc024000000000000),
        (0x3ff0000000000000, 0xbfb999999999999a, 0xc024000000000000),
        (0xbff0000000000000, 0xbfb999999999999a, 0x4022000000000000),
        (0x401e000000000000, 0x4000000000000000, 0x4008000000000000),
        (0xc01e000000000000, 0x4000000000000000, 0xc010000000000000),
        (0x401e000000000000, 0xc000000000000000, 0xc010000000000000),
        (0xc01e000000000000, 0xc000000000000000, 0x4008000000000000),
        (0x4004000000000000, 0x3fe0000000000000, 0x4014000000000000),
        (0xc004000000000000, 0x3fe0000000000000, 0xc014000000000000),
        (0x4010cccccccccccd, 0x3fb999999999999a, 0x4044800000000000),
        (0x3fe6666666666666, 0x3fb999999999999a, 0x4018000000000000),
        (0x3fd3333333333333, 0x3fb999999999999a, 0x4000000000000000),
        (0x0000000000000000, 0xc014000000000000, 0x8000000000000000),
        (0x0000000000000000, 0x4014000000000000, 0x0000000000000000),
        (0x8000000000000000, 0x4014000000000000, 0x8000000000000000),
        (0x0000000000000001, 0x0000000000000001, 0x3ff0000000000000),
        (0x0000000000000002, 0x0000000000000001, 0x4000000000000000),
        (0x4341c37937e08000, 0x4008000000000000, 0x4327af4c4a80aaaa),
        (0xc341c37937e08000, 0x4008000000000000, 0xc327af4c4a80aaae),
        (0x81a56e1fc2f8f359, 0x000730d67819e8d2, 0xc197d78404000000),
        (0x7e37e43c8800759c, 0x4008000000000000, 0x7e1fdafb60009cd0),
        (0x01a56e1fc2f8f359, 0x4008000000000000, 0x0000000000000000),
        (0x401c000000000000, 0x4000000000000000, 0x4008000000000000),
        (0xc01c000000000000, 0x4000000000000000, 0xc010000000000000),
        (0x401c000000000000, 0xc000000000000000, 0xc010000000000000),
        (0x430c6bf526340000, 0x3fb999999999999a, 0x4341c37937e08000),
        (0xc30c6bf526340000, 0x3fb999999999999a, 0xc341c37937e08000),
        (0x3fb999999999999a, 0x4008000000000000, 0x0000000000000000),
        (0x3ff0000000000000, 0x4008000000000000, 0x0000000000000000),
        (0x4000000000000000, 0x4008000000000000, 0x0000000000000000),
        (0x7fe1ccf385ebc8a0, 0x7fe1ccf385ebc8a0, 0x3ff0000000000000),
        (0xffe1ccf385ebc8a0, 0x7fe1ccf385ebc8a0, 0xbff0000000000000),
        (0x405edd2f1a9fbe77, 0x401f8f5c28f5c28f, 0x402e000000000000),
        (0xc05edd2f1a9fbe77, 0x401f8f5c28f5c28f, 0xc030000000000000),
        (0x7fefffffffffffff, 0x4000000000000000, 0x7fdfffffffffffff),
        (0x0010000000000000, 0x000012688b70e62b, 0x406bc00000000000),
        (0x0000000000000001, 0x0000000000000002, 0x0000000000000000),
        (0x0000000000000002, 0x000012688b70e62b, 0x0000000000000000),
        (0x4008000000000000, 0x3fd3333333333333, 0x4024000000000000),
        (0x3ff0000000000000, 0x4048800000000000, 0x0000000000000000),
        (0x401c000000000000, 0x4480f0cf064dd592, 0x0000000000000000),
        (0x3ff0000000000000, 0x44b52d02c7e14af6, 0x0000000000000000),
        (0x44b52d02c7e14af6, 0x3ff0000000000000, 0x44b52d02c7e14af6),
        (0xc4b52d02c7e14af6, 0x3ff0000000000000, 0xc4b52d02c7e14af6),
        (0x7fe1ccf385ebc8a0, 0x000730d67819e8d2, 0x7ff0000000000000),
        (0x3ff0000000000000, 0x000730d67819e8d2, 0x7fe1ccf385ebc8a0),
        (0x3ff0000000000000, 0x0000000000000001, 0x7ff0000000000000),
        (0x7fe1ccf385ebc8a0, 0x7e37e43c8800759c, 0x4197d783fc000000),
        (0x3fb999999999999a, 0x3fd3333333333333, 0x0000000000000000),
        (0x3ff0000000000000, 0x401c000000000000, 0x0000000000000000),
        (0x4059000000000000, 0x401c000000000000, 0x402c000000000000),
        (0x00000000000007e8, 0x00000000000000ca, 0x4024000000000000),
        (0xbefff63c1d41ce3b, 0x13661d6397b25d9f, 0xeb871fd3447d5189),
        (0xe93171f73581bfca, 0x498796dd8f0bd03b, 0xdf97aa49eb5c3693),
        (0xe5729a2e399101dd, 0x25f3ef0cd018db5f, 0xff6ddccc1b341081),
        (0xda81ff8afcee838e, 0x6968668cb4134fb7, 0xbff0000000000000),
        (0xdf76b253a1a36fc5, 0x695fecfcc418231d, 0xbff0000000000000),
        (0x955aba778b5e8e08, 0x45e4b6576a2bea0b, 0xbff0000000000000),
        (0xd1f4a66299c19446, 0x32a45e6777570909, 0xdf40388ad0fc4fa3),
        (0xd4ab6222dcad3082, 0x45bbca354dba7fa6, 0xcedf882944cf7b99),
        (0x91f132e13b56fbc2, 0x5725db0b5d134bc2, 0xbff0000000000000),
        (0xecb964ff198f128a, 0x646c8dfeb8d1b109, 0xc83c7563cb1550c9),
        (0xafea55979dfe7cb4, 0x64ece4a259476663, 0xbff0000000000000),
        (0xee857a831ac8945d, 0x350510f3cc8e2123, 0xf970502c76f33290),
        (0xe68246c4e0349288, 0x604c2e8252ce37d4, 0xc624c0b18e3a9c5d),
        (0xb120aa4e24e40385, 0x40562e7525460aa6, 0xbff0000000000000),
        (0xdea2de6bcbd11f4e, 0x2bae99fbb1c8ce1d, 0xf2e3bb2c74cb9875),
        (0xc535ad8c51145322, 0x48ffe51cc1b12a9a, 0xbff0000000000000),
        (0x88ace543b9af7fe4, 0x480683a572f14478, 0xbff0000000000000),
        (0x9b28a4bdab1d2baa, 0x3fa6ba2b099905f6, 0xbff0000000000000),
        (0xbd946e63fa1e009c, 0x19121df4c580c794, 0xe4720b35005e165e),
        (0xacafd2bd70474b17, 0x6aa8ed8697a49524, 0xbff0000000000000),
        (0xf594f0790b8c371a, 0x6a36f094ae59d22f, 0xcb4d35a197dd748e),
        (0xbcc5f77d6c1c097c, 0x6b785ad11c14e361, 0xbff0000000000000),
        (0xa62a9dd5f53d368a, 0x054d6bc6bd8d8282, 0xe0ccf3203b306ce3),
        (0xc7deee2c0d3a96e6, 0x13697c716868dc84, 0xf4636af933058342),
        (0xdf0b87eee0f35795, 0x546a4b93915a39de, 0xca90c07ecd6f06e5),
        (0xcf728365f7e8e6c4, 0x6060f15147d224df, 0xbff0000000000000),
        (0xd7906615104945e3, 0x6ed00543fd231197, 0xbff0000000000000),
        (0xa6206e665d78c1f6, 0x74711ab5a049a069, 0xbff0000000000000),
        (0x901fc355eaf2ddc4, 0x1f0e1863ceba2346, 0xbff0000000000000),
        (0xee124d95fddc1688, 0x6d12670cb9dbfe1c, 0xc0efd3c000000000),
        (0xcaa18f1a4c84f140, 0x71f615f2bb441a63, 0xbff0000000000000),
        (0xbe5ebf5948d67ba5, 0x1cf0d221683b478c, 0xe15d3f3e2810fa2c),
        (0xefa015171cc977e7, 0x60b844e510cb7c2b, 0xced53494c6f67821),
        (0xf821ff5e89ef4577, 0x3cf6e16de23cf712, 0xfb192bb57e7e89d9),
        (0xdd1d6f8b32a5d969, 0x42510cfb74900000, 0xdabb9f2ec89cfcea),
        (0x9593315e1b74fde3, 0x65a08587009a0d11, 0xbff0000000000000),
        (0xe7fca0fec87d363f, 0x4d00898c12f0a74b, 0xdaebb2e0a6f03eec),
        (0xde3a676b856a1590, 0x0cd9ce8048ef5b4c, 0xfff0000000000000),
        (0xb0b2fcac8b9a4b75, 0x28f3a44fc81925e8, 0xc7aeeee391138cb4),
        (0x9d5ccc22feb5bcdd, 0x0ec8e20de0926de9, 0xce82845903f4cc84),
        (0xf307eb131ae36ce4, 0x21fbf277e14004a3, 0xfff0000000000000),
        (0xadd82e850da5efe9, 0x29161c82bbea647a, 0xc4b17f85082ba855),
        (0xd045817b40ac6b0d, 0x0769e0a098c28f5e, 0xfff0000000000000),
        (0x883d40c7582d3a79, 0x7b65715e5fdf3f12, 0xbff0000000000000),
        (0x8270582926c685b5, 0x30bb3016bb5459a9, 0xbff0000000000000),
        (0xf57840435d21f0f5, 0x08784a2dc48b9239, 0xfff0000000000000),
        (0xdbe2479af9c4b3f7, 0x2757f9ebd38a9dd1, 0xf47865a738bc298c),
        (0x873fe78aa0743a4a, 0x08fb376120b79903, 0xbff0000000000000),
        (0xef2507c68d2fa081, 0x6567dc229e88543d, 0xc9ac34842871a9e9),
        (0xd3117d8878ec13e7, 0x636807016ed736aa, 0xbff0000000000000),
        (0xbf54686cd0e3b2c3, 0x3d042fdc722783f0, 0xc2402cd502a98000),
        (0xab200ca8d0333f5c, 0x208f272aff2032d2, 0xca807c5e0728be6c),
        (0x99386a9d6c553126, 0x362435778ca9fd6b, 0xbff0000000000000),
        (0xdf71b4ff67544c2e, 0x20e6576b3d8d4044, 0xfe795cac4bfba06b),
        (0xf4e42339a894e318, 0x06edfc5637d971a0, 0xfff0000000000000),
        (0xb5d097747f01afe3, 0x48c4bf38afbe7835, 0xbff0000000000000),
        (0xaf37067229f64e3a, 0x2694eea6b8f2e082, 0xc891998bd15a1d35),
        (0x9bc47ed1bdb8bbf7, 0x5c9437e4cbde22fa, 0xbff0000000000000),
        (0xe6ecd3e8ada19f3c, 0x2cca9c19bca7a277, 0xfa115569dae565b6),
        (0xf2d4bcda0b64b760, 0x4951b7446c685d65, 0xe972baa88397d607),
        (0xba1a78e37502c5b2, 0x52d292e160ac42c6, 0xbff0000000000000),
        (0xe434af1a1671e189, 0x09f208bf78f39c9c, 0xfff0000000000000),
        (0xb5215c4438d8fbfe, 0x65e9d4eb9ce09b57, 0xbff0000000000000),
        (0xe10d10f416e57749, 0x1e6c65226a235f0c, 0xfff0000000000000),
        (0xce0609e2f3bfd885, 0x6893d28555d625ab, 0xbff0000000000000),
        (0xac843bb7a0de848f, 0x39b4168ca9903f81, 0xbff0000000000000),
        (0xf860831eec9d1547, 0x153d7d61428d4a35, 0xfff0000000000000),
        (0xa725eb044143a38c, 0x75b06c6bba528aab, 0xbff0000000000000),
        (0x81cf280060d2ec21, 0x6ff23800e2ffcfad, 0xbff0000000000000),
        (0xd477f6862cfa5a80, 0x7cad8bbce0b9490a, 0xbff0000000000000),
        (0xa9427d2a7e9aedba, 0x3fb5e42c64e2d8a8, 0xbff0000000000000),
        (0xc784ee6e1ddfe95d, 0x7e19721c20086935, 0xbff0000000000000),
        (0xc5bae150c5a5355d, 0x48a05234ddb4013f, 0xbff0000000000000),
        (0x84d2e348a24c35b0, 0x0d43a16dae9e16e1, 0xbff0000000000000),
        (0xcb84f6d83f7ce24e, 0x197299e15c32a672, 0xf202085e6d461b29),
        (0xf7906d9c80e6dafa, 0x1b802f7c5da7d0c1, 0xfff0000000000000),
        (0x8420f6171e0bc1d2, 0x1f4bfdd60deec055, 0xbff0000000000000),
        (0xce99f4e8c71161e0, 0x5a73b44e65e84db1, 0xbff0000000000000),
        (0xde29949dfb8e8405, 0x2d77e04800c4ba0b, 0xf0a124666d30ce08),
        (0xbdd4e4dadb4ba5d1, 0x0bf8af28b613a3c9, 0xf1cb161f39085f30),
        ];
        for &(xb, yb, want) in table {
            let (x, y) = (f64::from_bits(xb), f64::from_bits(yb));
            assert_eq!(float_floor_div(x, y).to_bits(), want, "({x:e}) // ({y:e})");
        }
    }
}
#[cfg(test)]
mod d395_tests {
    use super::*;

    fn big(s: &str) -> BigInt {
        BigInt::parse_bytes(s.as_bytes(), 10).unwrap()
    }
    fn run(a: &str, b: &str) -> Result<f64, String> {
        int_true_div(&big(a), &big(b), 3).map_err(|d| d.to_string())
    }
    fn pow2(n: u32) -> BigInt {
        BigInt::from(2u32).pow(n)
    }

    /// D395：靶点——Python `int / int` 对拍（最短往返字面）。修前 `9007199254740993 / 3`
    /// 得 3002399751580330.5（双舍入）、`2^1100 / 2^1100` 先报「数值过大」。
    #[test]
    fn d395_int_true_div_python_pins() {
        assert_eq!(run("9007199254740993", "3").ok(), Some(3002399751580331.0));
        assert_eq!(run("7", "3").ok(), Some(7.0 / 3.0));
        assert_eq!(run("9007199254740993", "1").ok(), Some(9007199254740992.0)); // 半格并列 → 偶
        assert_eq!(run("9007199254740995", "1").ok(), Some(9007199254740996.0)); // 半格并列 → 偶
        // 巨整数相除（修前两端各自转 f64 即先报数值过大）
        assert_eq!(int_true_div(&pow2(1100), &pow2(1100), 3).ok(), Some(1.0));
        // 次正规域（含半格并列取偶）
        assert_eq!(int_true_div(&BigInt::from(1), &pow2(1074), 3).ok(), Some(5e-324));
        assert_eq!(int_true_div(&BigInt::from(3), &pow2(1075), 3).ok(), Some(1e-323));
        assert_eq!(int_true_div(&BigInt::from(5), &pow2(1075), 3).ok(), Some(1e-323));
        assert_eq!(int_true_div(&BigInt::from(7), &pow2(1075), 3).ok(), Some(2e-323));
        assert_eq!(int_true_div(&BigInt::from(1), &pow2(1075), 3).ok(), Some(0.0));
        assert_eq!(
            int_true_div(&BigInt::from(-1), &pow2(1074), 3).ok().map(|v| v.to_bits()),
            Some(1 | (1 << 63))
        );
        // 零与号
        assert_eq!(run("0", "5").ok(), Some(0.0));
        assert_eq!(run("0", "-5").ok().map(|v| v.to_bits()), Some(1 << 63));
        assert_eq!(run("-1", "3").ok(), Some(-1.0 / 3.0));
        assert_eq!(run("1", "-3").ok(), Some(-1.0 / 3.0));
        // 上溢：恰 2^1024、「舍入进位到 2^1024」、以及 2^1024−2（越过最大可表示值
        // DBL_MAX＝2^1024−2^971）同判；DBL_MAX 本身可表示
        let ovf = "运行时错误：浮点结果溢出（第 3 行）".to_string();
        assert_eq!(int_true_div(&pow2(1024), &BigInt::from(1), 3).err().map(|d| d.to_string()), Some(ovf));
        assert!(int_true_div(&(pow2(1024) - 1), &BigInt::from(1), 3).is_err());
        assert!(int_true_div(&(pow2(1024) - 2), &BigInt::from(1), 3).is_err());
        assert_eq!(
            int_true_div(&(pow2(1024) - pow2(971)), &BigInt::from(1), 3).ok(),
            Some(f64::MAX)
        );
        assert!(int_true_div(&(-pow2(1100)), &pow2(76), 3).is_err());
    }

    /// D395：位形级对拍表——CPython `a / b` 的结果位形（34 组靶点＋40 组确定性伪随机
    /// 大数，独立数据面；None＝商越出 f64 域）。三端任何一端改动舍入次序即在此红。
    #[test]
    fn d395_int_true_div_python_table() {
        let table: &[(&str, &str, Option<u64>)] = &[
        ("9007199254740993", "3", Some(0x4325555555555556)),
        ("7", "3", Some(0x4002aaaaaaaaaaab)),
        ("1", "3", Some(0x3fd5555555555555)),
        ("2", "3", Some(0x3fe5555555555555)),
        ("1", "202402253307310618352495346718917307049556649764142118356901358027430339567995346891960383701437124495187077864316811911389808737385793476867013399940738509921517424276566361364466907742093216341239767678472745068562007483424692698618103355649159556340810056512358769552333414615230502532186327508646006263307707741093494784", Some(0x0000000000000001)),
        ("3", "404804506614621236704990693437834614099113299528284236713802716054860679135990693783920767402874248990374155728633623822779617474771586953734026799881477019843034848553132722728933815484186432682479535356945490137124014966849385397236206711298319112681620113024717539104666829230461005064372655017292012526615415482186989568", Some(0x0000000000000002)),
        ("5", "404804506614621236704990693437834614099113299528284236713802716054860679135990693783920767402874248990374155728633623822779617474771586953734026799881477019843034848553132722728933815484186432682479535356945490137124014966849385397236206711298319112681620113024717539104666829230461005064372655017292012526615415482186989568", Some(0x0000000000000002)),
        ("7", "404804506614621236704990693437834614099113299528284236713802716054860679135990693783920767402874248990374155728633623822779617474771586953734026799881477019843034848553132722728933815484186432682479535356945490137124014966849385397236206711298319112681620113024717539104666829230461005064372655017292012526615415482186989568", Some(0x0000000000000004)),
        ("13582985290493858492773514283592667786034938469317445497485196697278130927542418487205392083207560592298578262953847383475038725543234929971155548342800628721885763499406390331782864144164680730766837160526223176512798435772129956553355286032203080380775759732320198985094884004069116123084147875437183658467465148948790552744165376", "13582985290493858492773514283592667786034938469317445497485196697278130927542418487205392083207560592298578262953847383475038725543234929971155548342800628721885763499406390331782864144164680730766837160526223176512798435772129956553355286032203080380775759732320198985094884004069116123084147875437183658467465148948790552744165376", Some(0x3ff0000000000000)),
        ("13582985290493858492773514283592667786034938469317445497485196697278130927542418487205392083207560592298578262953847383475038725543234929971155548342800628721885763499406390331782864144164680730766837160526223176512798435772129956553355286032203080380775759732320198985094884004069116123084147875437183658467465148948790552744165376", "75557863725914323419136", None),
        ("202402253307310618352495346718917307049556649764142118356901358027430339567995346891960383701437124495187077864316811911389808737385793476867013399940738509921517424276566361364466907742093216341239767678472745068562007483424692698618103355649159556340810056512358769552333414615230502532186327508646006263307707741093494784", "1", None),
        ("-202402253307310618352495346718917307049556649764142118356901358027430339567995346891960383701437124495187077864316811911389808737385793476867013399940738509921517424276566361364466907742093216341239767678472745068562007483424692698618103355649159556340810056512358769552333414615230502532186327508646006263307707741093494784", "3", None),
        ("179769313486231590772930519078902473361797697894230657273430081157732675805500963132708477322407536021120113879871393357658789768814416622492847430639474124377767893424865485276302219601246094119453082952085005768838150682342462881473913110540827237163350510684586298239947245938479716304835356329624224137216", "1", None),
        ("179769313486231590772930519078902473361797697894230657273430081157732675805500963132708477322407536021120113879871393357658789768814416622492847430639474124377767893424865485276302219601246094119453082952085005768838150682342462881473913110540827237163350510684586298239947245938479716304835356329624224137215", "1", None),
        ("10000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", Some(0x54b249ad2594c37d)),
        ("9007199254740993", "1", Some(0x4340000000000000)),
        ("9007199254740995", "1", Some(0x4340000000000002)),
        ("9007199254740997", "1", Some(0x4340000000000002)),
        ("-9007199254740993", "1", Some(0xc340000000000000)),
        ("7888609052210118054117285652827862296732064351090230047702789306640625", "40536215597144386832065866109016673800875222251012083746192454448001", Some(0x406853680bd15cc3)),
        ("-40536215597144386832065866109016673800875222251012083746192454448001", "7888609052210118054117285652827862296732064351090230047702789306640625", Some(0xbf750c2ff05e7645)),
        ("100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "1", Some(0x7fe1ccf385ebc8a0)),
        ("1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "1", None),
        ("100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "3", None),
        ("1152921504606846976", "233353910418880727661256384732077510105651144956362911415845480235747138199203332221171813728935134095443132426733051477601848634166855433083853213845102789634950534711763847553671963489593331907699786423270522774078818428325018686634247330308151332263564460639475875364779673017561538689090903124122342061853585179019296811159813378942173185", Some(0x0000000000000001)),
        ("1152921504606846975", "233353910418880727661256384732077510105651144956362911415845480235747138199203332221171813728935134095443132426733051477601848634166855433083853213845102789634950534711763847553671963489593331907699786423270522774078818428325018686634247330308151332263564460639475875364779673017561538689090903124122342061853585179019296811159813378942173184", Some(0x0000000000000001)),
        ("13510798882111488", "4503599627370496", Some(0x4008000000000000)),
        ("13510798882111489", "4503599627370496", Some(0x4008000000000000)),
        ("0", "5", Some(0x0000000000000000)),
        ("0", "-5", Some(0x8000000000000000)),
        ("-1", "3", Some(0xbfd5555555555555)),
        ("1", "-3", Some(0xbfd5555555555555)),
        ("-1", "-3", Some(0x3fd5555555555555)),
        ("-13582985290493858492773514283592667786034938469317445497485196697278130927542418487205392083207560592298578262953847383475038725543234929971155548342800628721885763499406390331782864144164680730766837160526223176512798435772129956553355286032203080380775759732320198985094884004069116123084147875437183658467465148948790552744165376", "13582985290493858492773514283592667786034938469317445497485196697278130927542418487205392083207560592298578262953847383475038725543234929971155548342800628721885763499406390331782864144164680730766837160526223176512798435772129956553355286032203080380775759732320198985094884004069116123084147875437183658467465148948790552744165376", Some(0xbff0000000000000)),
        ("166406222443790409682602185528926676752658811929841", "500802002307", Some(0x47ef3f5652638417)),
        ("-1122371598878631171", "10038992463455908", Some(0xc05bf3472db31637)),
        ("-190737395705819670357095931248854929720790230904249359182412340246413833169767129019825214386402814576658403014872550243133833441648426883978726076503707224651690171718873301655783713699558608725670069759938898730807413772114697100109442", "175835", Some(0xefe65bca9811f5fa)),
        ("-9152019315117027600429205158357545847666407030370674791440512909234831614466149072180238871603652386790653747800781261154117807104728841272188798121608553283034921822224672685975469623822841264512245839215966149897788175", "-593181786039365586834126594806285590393187627055415571454501496202023459500604767330967210000764539639156363076093913074026160325467061470113050202725794374609426611318960855792429800864910053304095280198399125762182227682731", Some(0x3ef02d9bab274c11)),
        ("3173624827355123408", "-751", Some(0xc32e06cdde187316)),
        ("-179477", "284515496166286255489536", Some(0xbc2745e41e397b31)),
        ("-781443583158631617808", "-31997800953421", Some(0x41774a59e3e80dcc)),
        ("-361529056034360429452792842068822546040", "-12711502731983", Some(0x453786a2d89a825b)),
        ("202000960251", "-1935782850", Some(0xc05a16777edc9c29)),
        ("3226173979080", "27995931982", Some(0x405ccf2ef79c0b4b)),
        ("1106566887347132328182490495402269210", "-39543204231004618", Some(0xc3f845a3a847cdae)),
        ("-354012878847983101597798728999165479611317640371198590821411762738388049459675639529443094526656522996248982537061207579517361797493486312004501707483339472555962484088594690707084900560631509", "-2859869944264931997579921076887033060337207601049358205542543216550155554604130061722811464834758055784125949760113158649113452882346326724839700083354004398447335731413691234699012877814653567588356393865531847693097672157867823649436843931169307152780389584154514663", Some(0x302caabdfde9b9ce)),
        ("-2", "-1013437", Some(0x3ec08e0560c30b41)),
        ("-4701507884506502452142673", "-10321881786890140357722690030572033397480615503381469360154071142479798784573852818717230444191981746545749041649297847772722902348206934089963837741621124590570098177020547279826702243015361022487838507246688316590916268082285683845093152755643096893603", Some(0x1086193e9408801b)),
        ("466261403", "-109353842712500633118789358461013135682740709380260652641864241653922823739314814513061149602623983092321767336191345534344518207016559600127242834523753234599960430381847511531847029109097873169411260505324873976134259115712881370885332821498560907999506240", Some(0x8c5e870ce7b25738)),
        ("325", "22109859729558431560448746913299739", Some(0x395314b038f09d71)),
        ("-1582450057789844576812630899923084634765736132241430121831891985264255533199859400711907871299308540248180599156407448510599987159030998007717706152184870065923219314609296120993339128168136933464573952397942949652345358260616761039458153136499819601782820163", "-33757791491324993582224", Some(0x70dd7c7a0fe7d526)),
        ("-2764422122522877987535413487591485116002484056222580409119037290778197419146439950526066135433016583456914947508764254688672661165831369966719380300884248345962824159501587655310041438805694867912908384837114125372604770359727282858986700971876052123623446824726089488149071889973157445074574734503", "7010019763400101781118312545769976935541286934599779524791960101953665508584824387600626672507509069142510077614113375273434086942624463972101813089727844195368455313681256452181146477060881403976779788551208594162923773522865772408541925184165411855169250233697732933826901838160471906479691617152246548096203510363957691668041974611038110", Some(0xb72196b706c64f50)),
        ("17426994032236350420", "-66", Some(0xc38d509ee0a9f9cb)),
        ("16928665527534618", "17679677289533018530910873586508303441336064110678331816116805600364051523903422915359981999472016367274882505446557506737227216583474642769311046042669564228779636357340749615114443804443466544168200629676530695871533696329503013351557484975932360553386265012307793840015006328236669", Some(0x087f9da6ba20ee5d)),
        ("24946520210", "221386458013639545426189", Some(0x3d3fb7acf57f51a6)),
        ("40128266057442035766277887206315953193087091377140161020560714042182417126857288407283445358069370985636322424359265571833186473943832199818908916217601017863200047623556569285358017511655750209116549097017011288632162383373374312342192548831067769490419894426462637243466899746378372475473156480044883966042150248993290152", "70423494", None),
        ("-21", "7559073185175318210968454241273125974673558900250942427747", Some(0xb43170439b037e52)),
        ("-5481118107533771595099777094130534341", "1456244560357826645706869592490", Some(0xc14cb74ffe631b9e)),
        ("200908299685008266108652718118377490362679902140559", "500614219809178531095973290091896573130770392947127325", Some(0x3f3a4d17ba057a98)),
        ("-201339494", "-29700", Some(0x40ba7b1b87e0d4f0)),
        ("1832297006462262901986905229320442897196608360510345921832705591713963422708738930303726879201132205760813545369804236270983751914452473123562462786864648991723801056107483691649695166137839819692748619101264019923122283038743750004911939582521871416637995036118762883939838864874081691888772203784572", "4532099357711051778169981845983659004850951581682469155982028051868331837941716814547983653841935646260769913740282917597324786919158225442279521242291465972913851107361631742663231072534366243799", Some(0x55a690468a33ebbd)),
        ("1661618160745954001791602461950822451560093340266517403657777531642844399636970112574791455347338596175132662145640123912434644873105796727128167712580289560527675887290651089587039503384482518523368753815083", "3221084358859925807559528066943726622776949502054281905755352250582354144819271638602601244965702257327729163395059852292341641537520242476721823934362685603676235857035349575493878831399536779564411841381836785061601413131988993087019289037369909745443325912532036923547888682884560375226231", Some(0x2e7008c2ca8ce4c6)),
        ("-43868141271840569159164124603230766610511355007210189264233143924201946501405581587985974953573437885155380715497361060821003969979741338737486708555929251830051799990311417358864641105923789441359911370169710584172908707864816060595728", "-11227502188381387104526727788103275650047254138189568284028487565398050408568942433641238451365400107731780146232970483063876932282204383894527237319813321761629866733407563622691694838294888901536253936648663345481381459716757793287756453342103194302611346673247120687181881", Some(0x37f545d8f7ad57d1)),
        ("-1505410725064749672456761434578443639325793315825301048499131140091379052567039113039043383805372267525543142713934352639246803700547608341117642590236395499042614678857852782435746189144116656797379455863141766980413271776008902533475116213846389539661730618710489011344290639577826790658569863659350878081196111269921", "-58330196013538771", Some(0x7e8344d3a2b96699)),
        ("-8486739359284106332493353400257135235", "-70401460052168747206060891176688529", Some(0x405e230ebe789907)),
        ("1035675927115134029096499845305608305223903546123847000858961499537599951600849013030713994515055588253452130333578333148602025790634279472870572850145734671477256564794806456636131702940345305789825814109209250072305456805285455977372458149490087585114778159372220139038770044141805735729256342397467509156976727106531243348373095558238", "321237561826091045452434036652640106529940144058090743172618582735278384485681057397735763050773649981268847489895933434608446279842028165399518799880368056047942491159853727885250327648676360251300387593407942617494989457292228664767034253440291546329754223151088321253729219081963336080105004871360295320396793543443699145", Some(0x42877533f20f62db)),
        ("-260073814205865934697456224237013203798996167213774448886222509003220247153690436304110441885268593512411383966607297189707209616636809082677241344797773446286518018497593497137003524331180196076738624461311655", "1023929925733860775625049693909823747010251668839937772878426726994338824532233011524715646330226212365341002775685539723768447433745947390596970201178714716790798514617595417050437315437076146286275357312968726709650545030868679936184965726410055", Some(0xb8559b896f0a445a)),
        ("67097914", "9", Some(0x415c7096f1c71c72)),
        ("505339693511269057962505682469504174634232932299803659442849424975585137513067059117461677831362535733373711970713957446536100016733695550349915271899575605380897949234782268340499282987181146366789066249374694535759084695002016533478527407108714420637614933003243335296682695400988469339332741443246388324679584729166541984207162915016567594091594228429808", "-21414772860597990311544376508038805386286936189765515343045683634196451187710581630874436052185396561544583610506530759586797146474394178484910477608467798881512274491842096261792034958890689752902900405768710694824909063328395862118865538158319399523726691622396000776316348617979755", Some(0xcf2ab62fbf1c7650)),
        ("-1594861", "466986189236424829169332867671442803964875001904071642159994804129287560162170505039354712116445638548417378149103400678296561858629158057292143541254074048021246143332129771889170045694784896791238346784005597390053492389730224346659725119917469786902167724830015552039530955", Some(0x87fcde2d6aaa4ad2)),
        ("-17258843791316181703250438399324334180956408821043206117731040831583458195595198283575351644514607252605367965891234106571547342775840367086438440021294293922351115638200509160388606274331532468", "2", Some(0xe7fe4331a2e4e05a)),
        ("6908", "6159547510400219928656001848903955599", Some(0x39174af99b577b60)),
        ("49589435223946111", "-104120512", Some(0xc1bc634c25f915f5)),
        ("-369125607678826328457046238", "-22594962698416153", Some(0x420e6de9dd8a809e)),
        ];
        for &(a, b, want) in table {
            let got = int_true_div(&big(a), &big(b), 3);
            match want {
                Some(w) => assert_eq!(got.ok().map(|v| v.to_bits()), Some(w), "{a} / {b}"),
                None => assert!(got.is_err(), "{a} / {b} 应溢出，得 {got:?}"),
            }
        }
    }
}

#[cfg(test)]
mod d396_tests {
    use super::*;
    use crate::ast::BinOp;

    fn rem(x: f64, y: f64) -> f64 {
        floor_op(BinOp::Mod, x, y)
    }

    /// D396：靶点——零结果随**除数**符号（CPython `float_rem`：mod 为 ±0 → copysign(0, wx)）。
    /// 修前随 IEEE fmod 的被除数符号：`保留(4.0 % -2.0, 1)` 得 `0.0`（CPython `-0.0`）。
    #[test]
    fn d396_float_mod_zero_sign_python_pins() {
        assert_eq!(rem(4.0, -2.0).to_bits(), 1 << 63); // CPython -0.0（修前 +0.0）
        assert_eq!(rem(-4.0, 2.0).to_bits(), 0); // CPython 0.0（修前 -0.0）
        assert_eq!(rem(0.0, -3.0).to_bits(), 1 << 63);
        assert_eq!(rem(-0.0, 3.0).to_bits(), 0);
        assert_eq!(rem(-0.0, -3.0).to_bits(), 1 << 63);
        assert_eq!(rem(0.0, 3.0).to_bits(), 0);
        assert_eq!(rem(5.0, 5.0).to_bits(), 0);
        assert_eq!(rem(5.0, -5.0).to_bits(), 1 << 63);
        assert_eq!(rem(-5.0, 5.0).to_bits(), 0);
        assert_eq!(rem(-5.0, -5.0).to_bits(), 1 << 63);
        assert_eq!(rem(-0.0, f64::INFINITY).to_bits(), 0); // fmod(-0, inf)=-0 → 随除数 +0
        assert_eq!(rem(-0.0, f64::NEG_INFINITY).to_bits(), 1 << 63);
        // 非零分支不变（CPython 同判，含 inf 除数的「异号 +y」奇性）
        assert_eq!(rem(-7.0, 2.0), 1.0);
        assert_eq!(rem(7.0, -2.0), -1.0);
        assert_eq!(rem(-5.0, f64::INFINITY), f64::INFINITY);
        assert_eq!(rem(-5.0, 3.0), 1.0);
        // NaN 仍走原路（`r == 0.0` 对 NaN 为假）
        assert!(rem(f64::NAN, 3.0).is_nan());
        assert!(rem(3.0, f64::NAN).is_nan());
        assert!(rem(3.0, 0.0).is_nan());
    }

    /// D396：**332 对 CPython 位形表**——零结果符号矩阵（13 个除数 × 4 个倍数 × 4 种符号组合）、
    /// x=±0 的 12 种除数、inf 除数的奇性、90 对确定性伪随机（CPython 实跑生成；224 行零结果中
    /// 112 行的零号与原 IEEE fmod 相反）。NaN 载荷不入表。
    #[test]
    fn d396_float_mod_python_table() {
        let f = f64::from_bits;
        let table: [(u64, u64, u64); 332] = [
            (0x3fe0000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0x3fe0000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0xbfe0000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0xbfe0000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0x3ff0000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0x3ff0000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0xbff0000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0xbff0000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0x3ff8000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0x3ff8000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0xbff8000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0xbff8000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0x4014000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0x4014000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0xc014000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0xc014000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0x4000000000000000, 0x4000000000000000, 0x0000000000000000),
            (0x4000000000000000, 0xc000000000000000, 0x8000000000000000),
            (0xc000000000000000, 0x4000000000000000, 0x0000000000000000),
            (0xc000000000000000, 0xc000000000000000, 0x8000000000000000),
            (0x4010000000000000, 0x4000000000000000, 0x0000000000000000),
            (0x4010000000000000, 0xc000000000000000, 0x8000000000000000),
            (0xc010000000000000, 0x4000000000000000, 0x0000000000000000),
            (0xc010000000000000, 0xc000000000000000, 0x8000000000000000),
            (0x4018000000000000, 0x4000000000000000, 0x0000000000000000),
            (0x4018000000000000, 0xc000000000000000, 0x8000000000000000),
            (0xc018000000000000, 0x4000000000000000, 0x0000000000000000),
            (0xc018000000000000, 0xc000000000000000, 0x8000000000000000),
            (0x4034000000000000, 0x4000000000000000, 0x0000000000000000),
            (0x4034000000000000, 0xc000000000000000, 0x8000000000000000),
            (0xc034000000000000, 0x4000000000000000, 0x0000000000000000),
            (0xc034000000000000, 0xc000000000000000, 0x8000000000000000),
            (0x4008000000000000, 0x4008000000000000, 0x0000000000000000),
            (0x4008000000000000, 0xc008000000000000, 0x8000000000000000),
            (0xc008000000000000, 0x4008000000000000, 0x0000000000000000),
            (0xc008000000000000, 0xc008000000000000, 0x8000000000000000),
            (0x4018000000000000, 0x4008000000000000, 0x0000000000000000),
            (0x4018000000000000, 0xc008000000000000, 0x8000000000000000),
            (0xc018000000000000, 0x4008000000000000, 0x0000000000000000),
            (0xc018000000000000, 0xc008000000000000, 0x8000000000000000),
            (0x4022000000000000, 0x4008000000000000, 0x0000000000000000),
            (0x4022000000000000, 0xc008000000000000, 0x8000000000000000),
            (0xc022000000000000, 0x4008000000000000, 0x0000000000000000),
            (0xc022000000000000, 0xc008000000000000, 0x8000000000000000),
            (0x403e000000000000, 0x4008000000000000, 0x0000000000000000),
            (0x403e000000000000, 0xc008000000000000, 0x8000000000000000),
            (0xc03e000000000000, 0x4008000000000000, 0x0000000000000000),
            (0xc03e000000000000, 0xc008000000000000, 0x8000000000000000),
            (0x4004000000000000, 0x4004000000000000, 0x0000000000000000),
            (0x4004000000000000, 0xc004000000000000, 0x8000000000000000),
            (0xc004000000000000, 0x4004000000000000, 0x0000000000000000),
            (0xc004000000000000, 0xc004000000000000, 0x8000000000000000),
            (0x4014000000000000, 0x4004000000000000, 0x0000000000000000),
            (0x4014000000000000, 0xc004000000000000, 0x8000000000000000),
            (0xc014000000000000, 0x4004000000000000, 0x0000000000000000),
            (0xc014000000000000, 0xc004000000000000, 0x8000000000000000),
            (0x401e000000000000, 0x4004000000000000, 0x0000000000000000),
            (0x401e000000000000, 0xc004000000000000, 0x8000000000000000),
            (0xc01e000000000000, 0x4004000000000000, 0x0000000000000000),
            (0xc01e000000000000, 0xc004000000000000, 0x8000000000000000),
            (0x4039000000000000, 0x4004000000000000, 0x0000000000000000),
            (0x4039000000000000, 0xc004000000000000, 0x8000000000000000),
            (0xc039000000000000, 0x4004000000000000, 0x0000000000000000),
            (0xc039000000000000, 0xc004000000000000, 0x8000000000000000),
            (0x3ff0000000000000, 0x3ff0000000000000, 0x0000000000000000),
            (0x3ff0000000000000, 0xbff0000000000000, 0x8000000000000000),
            (0xbff0000000000000, 0x3ff0000000000000, 0x0000000000000000),
            (0xbff0000000000000, 0xbff0000000000000, 0x8000000000000000),
            (0x4000000000000000, 0x3ff0000000000000, 0x0000000000000000),
            (0x4000000000000000, 0xbff0000000000000, 0x8000000000000000),
            (0xc000000000000000, 0x3ff0000000000000, 0x0000000000000000),
            (0xc000000000000000, 0xbff0000000000000, 0x8000000000000000),
            (0x4008000000000000, 0x3ff0000000000000, 0x0000000000000000),
            (0x4008000000000000, 0xbff0000000000000, 0x8000000000000000),
            (0xc008000000000000, 0x3ff0000000000000, 0x0000000000000000),
            (0xc008000000000000, 0xbff0000000000000, 0x8000000000000000),
            (0x4024000000000000, 0x3ff0000000000000, 0x0000000000000000),
            (0x4024000000000000, 0xbff0000000000000, 0x8000000000000000),
            (0xc024000000000000, 0x3ff0000000000000, 0x0000000000000000),
            (0xc024000000000000, 0xbff0000000000000, 0x8000000000000000),
            (0x401c000000000000, 0x401c000000000000, 0x0000000000000000),
            (0x401c000000000000, 0xc01c000000000000, 0x8000000000000000),
            (0xc01c000000000000, 0x401c000000000000, 0x0000000000000000),
            (0xc01c000000000000, 0xc01c000000000000, 0x8000000000000000),
            (0x402c000000000000, 0x401c000000000000, 0x0000000000000000),
            (0x402c000000000000, 0xc01c000000000000, 0x8000000000000000),
            (0xc02c000000000000, 0x401c000000000000, 0x0000000000000000),
            (0xc02c000000000000, 0xc01c000000000000, 0x8000000000000000),
            (0x4035000000000000, 0x401c000000000000, 0x0000000000000000),
            (0x4035000000000000, 0xc01c000000000000, 0x8000000000000000),
            (0xc035000000000000, 0x401c000000000000, 0x0000000000000000),
            (0xc035000000000000, 0xc01c000000000000, 0x8000000000000000),
            (0x4051800000000000, 0x401c000000000000, 0x0000000000000000),
            (0x4051800000000000, 0xc01c000000000000, 0x8000000000000000),
            (0xc051800000000000, 0x401c000000000000, 0x0000000000000000),
            (0xc051800000000000, 0xc01c000000000000, 0x8000000000000000),
            (0x3f50624dd2f1a9fc, 0x3f50624dd2f1a9fc, 0x0000000000000000),
            (0x3f50624dd2f1a9fc, 0xbf50624dd2f1a9fc, 0x8000000000000000),
            (0xbf50624dd2f1a9fc, 0x3f50624dd2f1a9fc, 0x0000000000000000),
            (0xbf50624dd2f1a9fc, 0xbf50624dd2f1a9fc, 0x8000000000000000),
            (0x3f60624dd2f1a9fc, 0x3f50624dd2f1a9fc, 0x0000000000000000),
            (0x3f60624dd2f1a9fc, 0xbf50624dd2f1a9fc, 0x8000000000000000),
            (0xbf60624dd2f1a9fc, 0x3f50624dd2f1a9fc, 0x0000000000000000),
            (0xbf60624dd2f1a9fc, 0xbf50624dd2f1a9fc, 0x8000000000000000),
            (0x3f689374bc6a7efa, 0x3f50624dd2f1a9fc, 0x0000000000000000),
            (0x3f689374bc6a7efa, 0xbf50624dd2f1a9fc, 0x8000000000000000),
            (0xbf689374bc6a7efa, 0x3f50624dd2f1a9fc, 0x0000000000000000),
            (0xbf689374bc6a7efa, 0xbf50624dd2f1a9fc, 0x8000000000000000),
            (0x3f847ae147ae147b, 0x3f50624dd2f1a9fc, 0x0000000000000000),
            (0x3f847ae147ae147b, 0xbf50624dd2f1a9fc, 0x8000000000000000),
            (0xbf847ae147ae147b, 0x3f50624dd2f1a9fc, 0x0000000000000000),
            (0xbf847ae147ae147b, 0xbf50624dd2f1a9fc, 0x8000000000000000),
            (0x3ddb7cdfd9d7bdbb, 0x3ddb7cdfd9d7bdbb, 0x0000000000000000),
            (0x3ddb7cdfd9d7bdbb, 0xbddb7cdfd9d7bdbb, 0x8000000000000000),
            (0xbddb7cdfd9d7bdbb, 0x3ddb7cdfd9d7bdbb, 0x0000000000000000),
            (0xbddb7cdfd9d7bdbb, 0xbddb7cdfd9d7bdbb, 0x8000000000000000),
            (0x3deb7cdfd9d7bdbb, 0x3ddb7cdfd9d7bdbb, 0x0000000000000000),
            (0x3deb7cdfd9d7bdbb, 0xbddb7cdfd9d7bdbb, 0x8000000000000000),
            (0xbdeb7cdfd9d7bdbb, 0x3ddb7cdfd9d7bdbb, 0x0000000000000000),
            (0xbdeb7cdfd9d7bdbb, 0xbddb7cdfd9d7bdbb, 0x8000000000000000),
            (0x3df49da7e361ce4c, 0x3ddb7cdfd9d7bdbb, 0x3ddb7cdfd9d7bdba),
            (0x3df49da7e361ce4c, 0xbddb7cdfd9d7bdbb, 0xba90000000000000),
            (0xbdf49da7e361ce4c, 0x3ddb7cdfd9d7bdbb, 0x3a90000000000000),
            (0xbdf49da7e361ce4c, 0xbddb7cdfd9d7bdbb, 0xbddb7cdfd9d7bdba),
            (0x3e112e0be826d695, 0x3ddb7cdfd9d7bdbb, 0x3aa0000000000000),
            (0x3e112e0be826d695, 0xbddb7cdfd9d7bdbb, 0xbddb7cdfd9d7bdb9),
            (0xbe112e0be826d695, 0x3ddb7cdfd9d7bdbb, 0x3ddb7cdfd9d7bdb9),
            (0xbe112e0be826d695, 0xbddb7cdfd9d7bdbb, 0xbaa0000000000000),
            (0x4202a05f20000000, 0x4202a05f20000000, 0x0000000000000000),
            (0x4202a05f20000000, 0xc202a05f20000000, 0x8000000000000000),
            (0xc202a05f20000000, 0x4202a05f20000000, 0x0000000000000000),
            (0xc202a05f20000000, 0xc202a05f20000000, 0x8000000000000000),
            (0x4212a05f20000000, 0x4202a05f20000000, 0x0000000000000000),
            (0x4212a05f20000000, 0xc202a05f20000000, 0x8000000000000000),
            (0xc212a05f20000000, 0x4202a05f20000000, 0x0000000000000000),
            (0xc212a05f20000000, 0xc202a05f20000000, 0x8000000000000000),
            (0x421bf08eb0000000, 0x4202a05f20000000, 0x0000000000000000),
            (0x421bf08eb0000000, 0xc202a05f20000000, 0x8000000000000000),
            (0xc21bf08eb0000000, 0x4202a05f20000000, 0x0000000000000000),
            (0xc21bf08eb0000000, 0xc202a05f20000000, 0x8000000000000000),
            (0x42374876e8000000, 0x4202a05f20000000, 0x0000000000000000),
            (0x42374876e8000000, 0xc202a05f20000000, 0x8000000000000000),
            (0xc2374876e8000000, 0x4202a05f20000000, 0x0000000000000000),
            (0xc2374876e8000000, 0xc202a05f20000000, 0x8000000000000000),
            (0x7e37e43c8800759c, 0x7e37e43c8800759c, 0x0000000000000000),
            (0x7e37e43c8800759c, 0xfe37e43c8800759c, 0x8000000000000000),
            (0xfe37e43c8800759c, 0x7e37e43c8800759c, 0x0000000000000000),
            (0xfe37e43c8800759c, 0xfe37e43c8800759c, 0x8000000000000000),
            (0x7e47e43c8800759c, 0x7e37e43c8800759c, 0x0000000000000000),
            (0x7e47e43c8800759c, 0xfe37e43c8800759c, 0x8000000000000000),
            (0xfe47e43c8800759c, 0x7e37e43c8800759c, 0x0000000000000000),
            (0xfe47e43c8800759c, 0xfe37e43c8800759c, 0x8000000000000000),
            (0x7e51eb2d66005835, 0x7e37e43c8800759c, 0x0000000000000000),
            (0x7e51eb2d66005835, 0xfe37e43c8800759c, 0x8000000000000000),
            (0xfe51eb2d66005835, 0x7e37e43c8800759c, 0x0000000000000000),
            (0xfe51eb2d66005835, 0xfe37e43c8800759c, 0x8000000000000000),
            (0x7e6ddd4baa009303, 0x7e37e43c8800759c, 0x0000000000000000),
            (0x7e6ddd4baa009303, 0xfe37e43c8800759c, 0x8000000000000000),
            (0xfe6ddd4baa009303, 0x7e37e43c8800759c, 0x0000000000000000),
            (0xfe6ddd4baa009303, 0xfe37e43c8800759c, 0x8000000000000000),
            (0x0000000000000001, 0x0000000000000001, 0x0000000000000000),
            (0x0000000000000001, 0x8000000000000001, 0x8000000000000000),
            (0x8000000000000001, 0x0000000000000001, 0x0000000000000000),
            (0x8000000000000001, 0x8000000000000001, 0x8000000000000000),
            (0x0000000000000002, 0x0000000000000001, 0x0000000000000000),
            (0x0000000000000002, 0x8000000000000001, 0x8000000000000000),
            (0x8000000000000002, 0x0000000000000001, 0x0000000000000000),
            (0x8000000000000002, 0x8000000000000001, 0x8000000000000000),
            (0x0000000000000003, 0x0000000000000001, 0x0000000000000000),
            (0x0000000000000003, 0x8000000000000001, 0x8000000000000000),
            (0x8000000000000003, 0x0000000000000001, 0x0000000000000000),
            (0x8000000000000003, 0x8000000000000001, 0x8000000000000000),
            (0x000000000000000a, 0x0000000000000001, 0x0000000000000000),
            (0x000000000000000a, 0x8000000000000001, 0x8000000000000000),
            (0x800000000000000a, 0x0000000000000001, 0x0000000000000000),
            (0x800000000000000a, 0x8000000000000001, 0x8000000000000000),
            (0x0000000000000003, 0x0000000000000003, 0x0000000000000000),
            (0x0000000000000003, 0x8000000000000003, 0x8000000000000000),
            (0x8000000000000003, 0x0000000000000003, 0x0000000000000000),
            (0x8000000000000003, 0x8000000000000003, 0x8000000000000000),
            (0x0000000000000006, 0x0000000000000003, 0x0000000000000000),
            (0x0000000000000006, 0x8000000000000003, 0x8000000000000000),
            (0x8000000000000006, 0x0000000000000003, 0x0000000000000000),
            (0x8000000000000006, 0x8000000000000003, 0x8000000000000000),
            (0x0000000000000009, 0x0000000000000003, 0x0000000000000000),
            (0x0000000000000009, 0x8000000000000003, 0x8000000000000000),
            (0x8000000000000009, 0x0000000000000003, 0x0000000000000000),
            (0x8000000000000009, 0x8000000000000003, 0x8000000000000000),
            (0x000000000000001e, 0x0000000000000003, 0x0000000000000000),
            (0x000000000000001e, 0x8000000000000003, 0x8000000000000000),
            (0x800000000000001e, 0x0000000000000003, 0x0000000000000000),
            (0x800000000000001e, 0x8000000000000003, 0x8000000000000000),
            (0x0010000000000000, 0x0010000000000000, 0x0000000000000000),
            (0x0010000000000000, 0x8010000000000000, 0x8000000000000000),
            (0x8010000000000000, 0x0010000000000000, 0x0000000000000000),
            (0x8010000000000000, 0x8010000000000000, 0x8000000000000000),
            (0x0020000000000000, 0x0010000000000000, 0x0000000000000000),
            (0x0020000000000000, 0x8010000000000000, 0x8000000000000000),
            (0x8020000000000000, 0x0010000000000000, 0x0000000000000000),
            (0x8020000000000000, 0x8010000000000000, 0x8000000000000000),
            (0x0028000000000000, 0x0010000000000000, 0x0000000000000000),
            (0x0028000000000000, 0x8010000000000000, 0x8000000000000000),
            (0x8028000000000000, 0x0010000000000000, 0x0000000000000000),
            (0x8028000000000000, 0x8010000000000000, 0x8000000000000000),
            (0x0044000000000000, 0x0010000000000000, 0x0000000000000000),
            (0x0044000000000000, 0x8010000000000000, 0x8000000000000000),
            (0x8044000000000000, 0x0010000000000000, 0x0000000000000000),
            (0x8044000000000000, 0x8010000000000000, 0x8000000000000000),
            (0x0000000000000000, 0x4008000000000000, 0x0000000000000000),
            (0x0000000000000000, 0xc008000000000000, 0x8000000000000000),
            (0x0000000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0x0000000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0x0000000000000000, 0x01a56e1fc2f8f359, 0x0000000000000000),
            (0x0000000000000000, 0x81a56e1fc2f8f359, 0x8000000000000000),
            (0x0000000000000000, 0x7e37e43c8800759c, 0x0000000000000000),
            (0x0000000000000000, 0xfe37e43c8800759c, 0x8000000000000000),
            (0x0000000000000000, 0x0000000000000001, 0x0000000000000000),
            (0x0000000000000000, 0x8000000000000001, 0x8000000000000000),
            (0x0000000000000000, 0x7ff0000000000000, 0x0000000000000000),
            (0x0000000000000000, 0xfff0000000000000, 0x8000000000000000),
            (0x8000000000000000, 0x4008000000000000, 0x0000000000000000),
            (0x8000000000000000, 0xc008000000000000, 0x8000000000000000),
            (0x8000000000000000, 0x3fe0000000000000, 0x0000000000000000),
            (0x8000000000000000, 0xbfe0000000000000, 0x8000000000000000),
            (0x8000000000000000, 0x01a56e1fc2f8f359, 0x0000000000000000),
            (0x8000000000000000, 0x81a56e1fc2f8f359, 0x8000000000000000),
            (0x8000000000000000, 0x7e37e43c8800759c, 0x0000000000000000),
            (0x8000000000000000, 0xfe37e43c8800759c, 0x8000000000000000),
            (0x8000000000000000, 0x0000000000000001, 0x0000000000000000),
            (0x8000000000000000, 0x8000000000000001, 0x8000000000000000),
            (0x8000000000000000, 0x7ff0000000000000, 0x0000000000000000),
            (0x8000000000000000, 0xfff0000000000000, 0x8000000000000000),
            (0x4014000000000000, 0x7ff0000000000000, 0x4014000000000000),
            (0x4014000000000000, 0xfff0000000000000, 0xfff0000000000000),
            (0xc014000000000000, 0x7ff0000000000000, 0x7ff0000000000000),
            (0xc014000000000000, 0xfff0000000000000, 0xc014000000000000),
            (0x4010000000000000, 0x7ff0000000000000, 0x4010000000000000),
            (0x4010000000000000, 0xfff0000000000000, 0xfff0000000000000),
            (0xc010000000000000, 0x7ff0000000000000, 0x7ff0000000000000),
            (0xc010000000000000, 0xfff0000000000000, 0xc010000000000000),
            (0x7fe1ccf385ebc8a0, 0x7ff0000000000000, 0x7fe1ccf385ebc8a0),
            (0x7fe1ccf385ebc8a0, 0xfff0000000000000, 0xfff0000000000000),
            (0xffe1ccf385ebc8a0, 0x7ff0000000000000, 0x7ff0000000000000),
            (0xffe1ccf385ebc8a0, 0xfff0000000000000, 0xffe1ccf385ebc8a0),
            (0x000093445b873158, 0xec524377f32fc7bb, 0xec524377f32fc7bb),
            (0x8000000000000066, 0x4e2d0188b2ba8eca, 0x4e2d0188b2ba8eca),
            (0xd21a95dfa7c13150, 0xd43ce3ae10be0ad2, 0xd21a95dfa7c13150),
            (0xa66124ff9c82882d, 0xdd557a2184d9b4b4, 0xa66124ff9c82882d),
            (0x902ebd67594b0568, 0x73324e8d737c5f0b, 0x73324e8d737c5f0b),
            (0x55e86ab659091af1, 0xeb8a7fec0c5c073e, 0xeb8a7fec0c5c073e),
            (0x342e74f473050038, 0x03706eebc05eb934, 0x0367df4aeb62d6d8),
            (0xef76cf5db5939909, 0x6ecca157ff3ded09, 0x6eb3469d1bfda2c0),
            (0x3f4bc5ead7aba2b7, 0xb2fba19db29f08d6, 0xb2dfc59105e262d8),
            (0xd18019bd66026aaa, 0x0bcd53844ee47dd1, 0x0bc4e12e22465dcf),
            (0xcf497816c48f2723, 0xbfcdc115df6555c5, 0xbfc2f77cf234f8c3),
            (0x91c72262f3133ed1, 0x617a90827632a7f3, 0x617a90827632a7f3),
            (0xaf00bf647d654c6c, 0x43cdc19433213b64, 0x43cdc19433213b64),
            (0x03ea61ec7189f2a1, 0xc5b28cb627fe9d11, 0xc5b28cb627fe9d11),
            (0x607dd179c75c43f6, 0xc64b16e575f1bc27, 0xc5fef380938d2b40),
            (0x9bd3f66da470c4eb, 0x8000000019f93350, 0x8000000006a84210),
            (0xbe3e1094d643f784, 0xabf12b879fc10a4e, 0xabc9c5a131e441c0),
            (0x533e933d412c461d, 0x8000000000159e70, 0x8000000000048ee0),
            (0x6a78cd2e154dfb12, 0xeb60a01bfeedd963, 0xeb609fea6491aec7),
            (0x284214391c8618c0, 0x44e4e0c72444ecb5, 0x284214391c8618c0),
            (0x8977e625dce6dcf8, 0x169c889e79a8b77d, 0x169c889e79a8b77d),
            (0xc655a6873d26b2b0, 0x8af120735e2e478e, 0x8ad5cc070d5d6560),
            (0xf9d77192559550c0, 0xc016ba5e353f7cee, 0xbfe80f12cf727180),
            (0x9380ed18aed7d0d9, 0x2b20f46bf3eb6601, 0x2b20f46bf3eb6601),
            (0x26502380bd8ac974, 0x3947173e687c6ce4, 0x26502380bd8ac974),
            (0x1fb4982a236bc140, 0xcd35a8b3ae9c15ab, 0xcd35a8b3ae9c15ab),
            (0x245d5e2feabf8486, 0x2f244bc858459024, 0x245d5e2feabf8486),
            (0xba1a65378ae4ea90, 0x8707a6daaeb8572f, 0x87032a9b2a672e27),
            (0x99600dfbd64122da, 0xfb4da3ad3aef4b52, 0x99600dfbd64122da),
            (0x6820fea7a2cf66a7, 0x693d881d92c1af8d, 0x6820fea7a2cf66a7),
            (0xbc870ef54646d497, 0x15a928c9cfcfc983, 0x158c0a24bc4d84c4),
            (0x5dd23149f1f555bb, 0x91a992f14490702c, 0x91a49926cbafc7f8),
            (0x24d42dff75068775, 0x6620f9024f85e051, 0x24d42dff75068775),
            (0x61660269ed2b6a5e, 0xc3a81bb369d486cc, 0xc3a7d0aeb027982c),
            (0x2cdff55511e8e2ed, 0x826b2401da8c12ba, 0x826b0b660af2d60c),
            (0x1af133e99970fc0a, 0xeeff118cea798a27, 0xeeff118cea798a27),
            (0xee9ad9e8b3d50072, 0x5f0df9f90dfed3c5, 0x5ef1744b017cfc70),
            (0x01999ca6efafaa1a, 0x76e74c4722b0e2e5, 0x01999ca6efafaa1a),
            (0xc56fd25d43137daf, 0x734f8daf3791fe24, 0x734f8daf3791fe24),
            (0xb660f2ac16a6fa51, 0x055b3a2efed84220, 0x050708874e716800),
            (0x514e557fa0cea44d, 0x98c4ad57f6780298, 0x984383bf34e33800),
            (0xb95b42726d244928, 0xb652219a1ef905d5, 0xb62bb969e1ba5980),
            (0x4b36e5b3d7ce1c4b, 0x051bd747f514dcc8, 0x04fbeec7f654c760),
            (0x63caa711414e7b43, 0x1b51997e2f5f5b6f, 0x1b1ff8f689f2b1d0),
            (0x8b1fc163dab30dcd, 0xf2c50ea902b4dce5, 0x8b1fc163dab30dcd),
            (0x23b0a231dc1acaa3, 0x4d55b47f29284bc1, 0x23b0a231dc1acaa3),
            (0xad81f7107c82ebee, 0x5fe34ee314ccf5cf, 0x5fe34ee314ccf5cf),
            (0x301202810141e846, 0x66008a899e509a3b, 0x301202810141e846),
            (0xe6ec680d9fb62357, 0x77fc3824b0468f7b, 0x77fc3824b0468f7b),
            (0xde33f47bc145c298, 0x4592d3091cbefc2b, 0x458b41df2be8680e),
            (0x3a3a57e6b4993648, 0x7b2ae64521f7595e, 0x3a3a57e6b4993648),
            (0x5d0067fe5dd25557, 0xe6e9dd0db956c7af, 0xe6e9dd0db956c7af),
            (0x05bec9308a9aacd9, 0xa6a2b702063da5a8, 0xa6a2b702063da5a8),
            (0x34d48e6e41027ae7, 0x8985e2ddeeb7fbf4, 0x89835ec1fe2ed188),
            (0x976635dcb4244fa2, 0x6fd80fc8d8547d25, 0x6fd80fc8d8547d25),
            (0xa9668bc73b7c4253, 0x07bde3544e09081e, 0x079284e718108908),
            (0x572d78c69984c3ac, 0x3d4426345ce45d3c, 0x3d245a062209df70),
            (0x24447c626b5bcd1c, 0x63cb88b03a5cad1b, 0x24447c626b5bcd1c),
            (0x9befa885c8d117a6, 0x9ac2ac3def79a3e1, 0x9ab0991a9bf896c8),
            (0xadd5c48cf7a7137f, 0xe20fcc7063646713, 0xadd5c48cf7a7137f),
            (0x8a91e4b2114f2edf, 0x858bc5c14e5f429e, 0x8586eab7d6e835de),
            (0x50eb7e1c3eee2071, 0x05f0809d73105a0b, 0x05e33c288b1ec27a),
            (0x2bba8e52222dffcd, 0x6f0bf931fb8e49c4, 0x2bba8e52222dffcd),
            (0xda3a40e0ee0459a3, 0x9510ce3b6550d090, 0x94f7cd611e4c0600),
            (0x557bae19eeaaea27, 0xf211131f82e598d3, 0xf211131f82e598d3),
            (0xa23aa7982d18b0cb, 0xf4a88d282023095b, 0xa23aa7982d18b0cb),
            (0xab29991ae58d9e90, 0xb4dd8ee59171d064, 0xab29991ae58d9e90),
            (0x47b936f6c87f47a8, 0x5bbd5e0664939d9e, 0x47b936f6c87f47a8),
            (0xe9e5be6bc72d865f, 0xad3f580f66d9e7a4, 0xad398d9caaab92a0),
            (0x5d00227902253583, 0x41ecd35c3ff8fbe8, 0x41e9bc16a9113b10),
            (0x7aca9212c11f67bf, 0x6727536cad35d4bc, 0x6717ae2440d54e60),
            (0xc8195e4bc3e3ad84, 0xff7860abaad03c9f, 0xc8195e4bc3e3ad84),
            (0xfe51c09ea215ffee, 0x77519664b464b9e0, 0x770d6f6b6c302000),
            (0x1c942079bad4f50f, 0xdf8e8c05f3a15d07, 0xdf8e8c05f3a15d07),
            (0x4bbc8a0101db63b7, 0x95193cddfbd33457, 0x950842202d1cb1de),
            (0xde665fc534abe2b3, 0x784dd4677eacf159, 0x784dd4677eacf159),
            (0xe0e0a052299ab0aa, 0xc1882af8cf9b6cbe, 0xc17e20cae5d7b348),
            (0x7d47e3d70a48a9e4, 0xe463a1a0b67c8330, 0xe434ed1bceeb5700),
            (0x8242d5c9ea5ccde1, 0x5b526e3b89319485, 0x5b526e3b89319485),
            (0xb15f7f9b788b7a2f, 0xcbf1a56453bfc53f, 0xb15f7f9b788b7a2f),
            (0x9da1b0c141c489a8, 0xa5e8c7de464c0de7, 0x9da1b0c141c489a8),
            (0xbdc70aac8ed4f60e, 0x1e055e5845773845, 0x1e03c22e5c3785f7),
            (0x601b542201d7e866, 0x326e350b6069ba54, 0x32601d4ed00006d0),
            (0x92e081ca8e0ae8d3, 0x279580897ad7b781, 0x279580897ad7b781),
            (0x6464374374f3c2c6, 0xd1606b54babffb5e, 0xd148fffc9f5f40c0),
            (0xc4b4a71ca517e9e8, 0x5cc2b1ca7d65c9e3, 0x5cc2b1ca7d65c9e3),
            (0xd9ad527a2dfa58b7, 0x7ae3c06a46d66798, 0x7ae3c06a46d66798),
            (0x7070f5ca20276649, 0x7988221c3334121a, 0x7070f5ca20276649),
        ];
        for (xb, yb, want) in table {
            assert_eq!(
                rem(f(xb), f(yb)).to_bits(),
                want,
                "{} % {}",
                f(xb),
                f(yb)
            );
        }
    }
}
