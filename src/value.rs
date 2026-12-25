use crate::ast::{Param, Stmt};
use num_bigint::BigInt;
use num_traits::ToPrimitive;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

#[derive(Clone)]
pub enum Value {
    /// i64 快路径（D024 预留的小整数优化；与 Int 语义恒同——只快不减）
    Small(i64),
    Int(BigInt),
    Float(f64),
    Str(Rc<String>),
    Bool(bool),
    Null,
    Array(Rc<RefCell<Vec<Value>>>),
    Dict(Rc<RefCell<DictInner>>),
    Func(Rc<Closure>),
    /// 字节码后端的函数值
    ByteFn(Rc<crate::vm::ByteClosure>),
    /// 内置函数值（D075：?008 裁定 B——一等值；名字恒为 canonical 规范名）。
    /// 三端同权：可存变量、可作实参、可判等；打印形〈内置函数〉，类型名「函数」。
    Builtin(String),
}

/// BigInt → Value：能进 i64 快车道就进（所有整数产出的唯一出口，双后端共用）
pub fn norm_bigint(n: BigInt) -> Value {
    match n.to_i64() {
        Some(i) => Value::Small(i),
        None => Value::Int(n),
    }
}

/// 字典：插入序 + O(1) 查改（Q053 意向的插入序承诺）
pub struct DictInner {
    pub entries: Vec<(String, Value)>,
    index: HashMap<String, usize>,
}

impl DictInner {
    pub fn new() -> Self {
        DictInner {
            entries: vec![],
            index: HashMap::new(),
        }
    }
    pub fn get(&self, k: &str) -> Option<Value> {
        self.index.get(k).map(|&i| self.entries[i].1.clone())
    }
    pub fn set(&mut self, k: String, v: Value) {
        if let Some(&i) = self.index.get(&k) {
            self.entries[i].1 = v;
        } else {
            self.index.insert(k.clone(), self.entries.len());
            self.entries.push((k, v));
        }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn keys(&self) -> Vec<String> {
        self.entries.iter().map(|(k, _)| k.clone()).collect()
    }
}

impl Default for DictInner {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Closure {
    pub name: Option<String>,
    pub params: Vec<Param>,
    pub body: Vec<Stmt>,
    pub scope: Rc<Scope>,
}

/// 作用域链：Rc 共享即闭包按引用捕获（可写）；块/循环/调用帧各推一层
pub struct Scope {
    pub vars: RefCell<HashMap<String, Value>>,
    /// 本块内 `函数` 声明的名字（块入口预扫——D075）：
    /// 名字解析的遮蔽面。声明尚未执行时读作 空（与 VM 提升槽同判）；
    /// 顶层不入此表（顶层是全局槽，未赋值时 LoadGlobal 直接 die）。
    fn_names: RefCell<HashSet<String>>,
    /// D186：缺省表达式内创建的闭包所捕获的「过滤视图」——本集合中的名字
    /// （当前参数及其后参）在定义帧本层不可见：读/写/提取一律跳过 parent
    /// 本层直达定义域。空集＝普通作用域。
    hide: RefCell<HashSet<String>>,
    pub parent: Option<Rc<Scope>>,
}

impl Scope {
    pub fn root() -> Rc<Scope> {
        Rc::new(Scope {
            vars: RefCell::new(HashMap::new()),
            fn_names: RefCell::new(HashSet::new()),
            hide: RefCell::new(HashSet::new()),
            parent: None,
        })
    }
    pub fn child(p: &Rc<Scope>) -> Rc<Scope> {
        Rc::new(Scope {
            vars: RefCell::new(HashMap::new()),
            fn_names: RefCell::new(HashSet::new()),
            hide: RefCell::new(HashSet::new()),
            parent: Some(p.clone()),
        })
    }
    /// D186：缺省表达式内的闭包捕获视图。`hidden`＝当前参数及其后参——
    /// 求值时尚未绑定（D182 已立法不可见）；闭包按引用捕获会把「稍后绑定」
    /// 的后参槽一并看见（晚绑定形曾三方＝2，与词法闭合分裂）。视图在查
    /// parent（定义帧）本层时跳过 hidden 名，直达定义域——两形态统一回落。
    ///
    /// **不变量（D188）**：调用方必须保证 `p` 就是缺省求值帧、视图紧贴其下
    /// （`get_outer` 按 `parent.parent` 定位定义域）。D186 首版未校验站位，
    /// 缺省期任意动态深度创建的 lambda 都装了视图，被调函数局部的同名变量
    /// 被多跳一层（树独有语义分裂）。
    pub fn filtered(p: &Rc<Scope>, hidden: &[String]) -> Rc<Scope> {
        Rc::new(Scope {
            vars: RefCell::new(HashMap::new()),
            fn_names: RefCell::new(HashSet::new()),
            hide: RefCell::new(hidden.iter().cloned().collect()),
            parent: Some(p.clone()),
        })
    }
    fn hidden(&self, n: &str) -> bool {
        self.hide.borrow().contains(n)
    }
    /// 跳过 parent 本层（定义帧）查定义域——过滤视图专用。
    fn get_outer(&self, n: &str) -> Option<Value> {
        self.parent
            .as_ref()
            .and_then(|p| p.parent.as_ref())
            .and_then(|pp| pp.get(n))
    }
    /// 块入口预扫登记（D075）——只登本块直接 `函数定` 名
    pub fn declare_fn(&self, n: &str) {
        self.fn_names.borrow_mut().insert(n.to_string());
    }
    pub fn declares_fn(&self, n: &str) -> bool {
        self.fn_names.borrow().contains(n)
    }
    pub fn get(&self, n: &str) -> Option<Value> {
        if let Some(v) = self.vars.borrow().get(n) {
            return Some(v.clone());
        }
        // D075：提升名在本块内先占位——声明未执行时读作 空，不得穿透到
        // 外层/内置（VM 局部槽同判；否则树会静默拿到同名的内置值）。
        if self.fn_names.borrow().contains(n) {
            return Some(Value::Null);
        }
        if self.hidden(n) {
            return self.get_outer(n);
        }
        self.parent.as_ref().and_then(|p| p.get(n))
    }
    pub fn define(&self, n: String, v: Value) {
        self.vars.borrow_mut().insert(n, v);
    }
    /// 赋值：沿链找到定义层修改；未定义返回 false。
    /// D075：提升名（未执行声明）也算本层已绑定——写入占位槽，后声明覆盖，
    /// 与 VM StoreLocal 写提升槽同判。
    pub fn assign(&self, n: &str, v: Value) -> bool {
        if self.vars.borrow().contains_key(n) || self.fn_names.borrow().contains(n) {
            self.vars.borrow_mut().insert(n.to_string(), v);
            true
        } else if self.hidden(n) {
            self.parent
                .as_ref()
                .and_then(|p| p.parent.as_ref())
                .is_some_and(|pp| pp.assign(n, v))
        } else {
            self.parent.as_ref().is_some_and(|p| p.assign(n, v))
        }
    }
    /// v3b 提取式装载：沿链找到定义层，换出原值（Null 占位；窗口内无并发观察者）。
    /// D075：提升名占位槽的当前值是 空——照实交出，不穿透。
    pub fn take_var(&self, n: &str) -> Option<Value> {
        if self.vars.borrow().contains_key(n) {
            let old = self.vars.borrow_mut().insert(n.to_string(), Value::Null);
            return old;
        }
        if self.fn_names.borrow().contains(n) {
            return Some(Value::Null);
        }
        if self.hidden(n) {
            return self
                .parent
                .as_ref()
                .and_then(|p| p.parent.as_ref())
                .and_then(|pp| pp.take_var(n));
        }
        self.parent.as_ref().and_then(|p| p.take_var(n))
    }
}

pub fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Small(_) | Value::Int(_) | Value::Float(_) => "数",
        Value::Str(_) => "文字",
        Value::Bool(_) => "真假值",
        Value::Null => "空",
        Value::Array(_) => "数组",
        Value::Dict(_) => "字典",
        Value::Func(_) => "函数",
        Value::ByteFn(_) => "函数",
        Value::Builtin(_) => "函数",
    }
}

/// 浮点打印：整值省 .0（D021）；其余最短往返
pub fn fmt_float(f: f64) -> String {
    if f.is_nan() {
        // D042 勘误批后 inf/NaN 生产臂已全封（`//` 浮点溢出与 `/` 同判 die，
        // `%inf` 通道随之不可达）——此分支与原生 fltspec::fmt_float_spec 孪生同文，
        // 属防御性形；正常语言路径不达。
        return "NaN".into();
    }
    if f == f.trunc() && f.abs() < 1e15 {
        format!("{}", f.trunc() as i64)
    } else {
        format!("{}", f)
    }
}

/// D339：文字包装＝`引` 同一转义核（D065 壳律：五转义 `\ " \n \t \r`，其余照原样）。
/// 容器 repr 的元素与字典键、`断言等` 的嵌入值、`引` 内置三处共用（判据单一事实源）。
pub fn quote_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// 嵌套打印形（D034）：集合内的文字加半角引号——D339 起与 `引` 同核（转义五字符）
fn fmt_nested(v: &Value, d: usize) -> String {
    match v {
        Value::Str(s) => quote_str(s.as_str()),
        other => fmt_depth(other, d),
    }
}

/// D098：打印深度上限——自引用容器曾无限递归栈溢出；超限截断
/// （打印尽力而为，无错误通道；与原生 rt_repr_len/repr_app 上限 64 同判）
const FMT_MAX_DEPTH: usize = 64;

fn fmt_depth(v: &Value, d: usize) -> String {
    if d > FMT_MAX_DEPTH {
        return "〈…〉".into();
    }
    match v {
        Value::Small(i) => i.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Float(f) => fmt_float(*f),
        Value::Str(s) => s.as_str().to_owned(),
        Value::Bool(b) => if *b { "true" } else { "false" }.into(),
        Value::Null => "空".into(),
        Value::Array(a) => {
            let parts: Vec<String> = a.borrow().iter().map(|x| fmt_nested(x, d + 1)).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Dict(d2) => {
            let parts: Vec<String> = d2
                .borrow()
                .entries
                .iter()
                .map(|(k, v)| format!("{}: {}", quote_str(k), fmt_nested(v, d + 1)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        Value::Func(f) => match &f.name {
            Some(n) => format!("〈函数 {}〉", n),
            None => "〈函数〉".into(),
        },
        Value::ByteFn(f) => match &f.name {
            Some(n) => format!("〈函数 {}〉", n),
            None => "〈函数〉".into(),
        },
        Value::Builtin(_) => "〈内置函数〉".into(),
    }
}

/// 嵌套打印形（D130 断言等 失败消息嵌入——文字带引号，容器内同形）
pub fn repr_embed(v: &Value) -> String {
    fmt_nested(v, 1)
}

/// 顶层打印形（D034）
pub fn fmt_top(v: &Value) -> String {
    fmt_depth(v, 0)
}
