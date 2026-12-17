//! The "join-URI-References" of C14N 1.1 §2.4: RFC 3986 §5.2 with relative bases kept relative.

struct Parts<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    path: String,
    query: Option<&'a str>,
}

fn parse(uri: &str) -> Parts<'_> {
    let rest = uri.split_once('#').map_or(uri, |(r, _)| r);
    let (rest, query) = rest
        .split_once('?')
        .map_or((rest, None), |(r, q)| (r, Some(q)));
    let (scheme, rest) = match rest.find(':') {
        Some(i) if i > 0 && !rest[..i].contains('/') => (Some(&rest[..i]), &rest[i + 1..]),
        _ => (None, rest),
    };
    let (authority, path) = match rest.strip_prefix("//") {
        Some(r) => {
            let end = r.find('/').unwrap_or(r.len());
            (Some(&r[..end]), &r[end..])
        }
        None => (None, rest),
    };
    Parts {
        scheme,
        authority,
        path: path.to_owned(),
        query,
    }
}

pub(super) fn join(base: &str, reference: &str) -> String {
    let mut b = parse(base);
    if b.path == ".." || b.path.ends_with("/..") {
        b.path.push('/');
    }
    let r = parse(reference);
    let (scheme, authority, path, query) = if r.scheme.is_some() {
        (r.scheme, r.authority, remove_dots(&r.path), r.query)
    } else if r.authority.is_some() {
        (b.scheme, r.authority, remove_dots(&r.path), r.query)
    } else if r.path.is_empty() {
        (b.scheme, b.authority, b.path.clone(), r.query.or(b.query))
    } else if r.path.starts_with('/') {
        (b.scheme, b.authority, remove_dots(&r.path), r.query)
    } else {
        let merged = if b.authority.is_some() && b.path.is_empty() {
            format!("/{}", r.path)
        } else {
            match b.path.rfind('/') {
                Some(i) => format!("{}{}", &b.path[..=i], r.path),
                None => r.path.clone(),
            }
        };
        (b.scheme, b.authority, remove_dots(&merged), r.query)
    };
    let mut out = String::new();
    if let Some(s) = scheme {
        out.push_str(s);
        out.push(':');
    }
    if let Some(a) = authority {
        out.push_str("//");
        out.push_str(a);
    }
    out.push_str(&path);
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

/// RFC 3986 §5.2.4 as C14N 1.1 Appendix A modifies it: leading `..` kept, repeated `/` folded.
pub(super) fn remove_dots(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut collapsed = path.to_owned();
    while collapsed.contains("//") {
        collapsed = collapsed.replace("//", "/");
    }
    let body = collapsed.strip_prefix('/').unwrap_or(&collapsed);
    let segments: Vec<&str> = body.split('/').collect();
    let mut out: Vec<&str> = Vec::new();
    for (i, segment) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        match *segment {
            "." => {}
            ".." => {
                if out.last().is_some_and(|s| *s != "..") {
                    out.pop();
                } else if !absolute {
                    out.push("..");
                }
            }
            s => {
                out.push(s);
                continue;
            }
        }
        if last {
            out.push("");
        }
    }
    let joined = out.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}
