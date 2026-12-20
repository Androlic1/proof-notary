// Deterministic JSON: sorted keys, no whitespace, only plain data. The same value always gives the same bytes.

export function canonical(value) {
  return walk(value, 0);
}

function walk(v, depth) {
  if (depth > 32) throw new TypeError('canonical: nesting too deep');
  if (v === null) return 'null';
  switch (typeof v) {
    case 'string':
      return JSON.stringify(v);
    case 'boolean':
      return v ? 'true' : 'false';
    case 'number':
      if (!Number.isSafeInteger(v)) throw new TypeError('canonical: numbers must be safe integers (send large or fractional values as strings)');
      return String(v);
    case 'object': {
      if (Array.isArray(v)) return '[' + v.map((x) => walk(x, depth + 1)).join(',') + ']';
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw new TypeError('canonical: only plain objects are allowed');
      const keys = Object.keys(v).sort();
      return '{' + keys.map((k) => {
        if (v[k] === undefined) throw new TypeError(`canonical: "${k}" is undefined`);
        return JSON.stringify(k) + ':' + walk(v[k], depth + 1);
      }).join(',') + '}';
    }
    default:
      throw new TypeError('canonical: unsupported type ' + typeof v);
  }
}
