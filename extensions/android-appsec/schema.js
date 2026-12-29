import fs from "node:fs";

export function loadSchemaRegistry() {
  const schemas = {};
  for (const name of ["planner-output.schema.json", "finding-analysis.schema.json", "hook-templates.schema.json"]) {
    schemas[name] = JSON.parse(fs.readFileSync(new URL(`./schemas/${name}`, import.meta.url), "utf8"));
  }
  return schemas;
}

function resolveRef(ref, root, schemas) {
  const [file, pointer] = ref.split("#");
  let value = file ? schemas[file] : root;
  if (!value) throw new Error(`Unknown schema reference: ${ref}`);
  for (const part of (pointer || "").split("/").filter(Boolean)) {
    value = value?.[part.replaceAll("~1", "/").replaceAll("~0", "~")];
  }
  if (!value) throw new Error(`Unresolved schema reference: ${ref}`);
  return value;
}

export function validateSchema(value, schema, options = {}, path = "$", root = schema) {
  const schemas = options.schemas || {};
  const errors = [];
  if (!schema || typeof schema !== "object") return errors;
  if (schema.$ref) {
    return validateSchema(value, resolveRef(schema.$ref, options.root || root, schemas), options, path, options.root || root);
  }
  if (schema.const !== undefined && value !== schema.const) errors.push(`${path}: expected const ${JSON.stringify(schema.const)}`);
  if (schema.enum && !schema.enum.includes(value)) errors.push(`${path}: expected one of ${schema.enum.join(",")}`);
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actual = value === null ? "null" : Array.isArray(value) ? "array" : typeof value === "number" && Number.isInteger(value) ? "integer" : typeof value;
    const compatible = types.some((type) => type === actual || (type === "number" && actual === "integer"));
    if (!compatible) {
      errors.push(`${path}: expected ${types.join("|")}, got ${actual}`);
      return errors;
    }
  }
  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) errors.push(`${path}: shorter than ${schema.minLength}`);
    if (schema.maxLength !== undefined && value.length > schema.maxLength) errors.push(`${path}: longer than ${schema.maxLength}`);
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errors.push(`${path}: does not match ${schema.pattern}`);
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) errors.push(`${path}: fewer than ${schema.minItems} items`);
    if (schema.maxItems !== undefined && value.length > schema.maxItems) errors.push(`${path}: more than ${schema.maxItems} items`);
    if (schema.items) value.forEach((item, index) => errors.push(...validateSchema(item, schema.items, options, `${path}[${index}]`, root)));
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const name of schema.required || []) {
      if (value[name] === undefined) errors.push(`${path}: missing required ${name}`);
    }
    const properties = schema.properties || {};
    for (const [name, child] of Object.entries(value)) {
      if (child === undefined) continue;
      if (properties[name]) {
        errors.push(...validateSchema(child, properties[name], options, `${path}.${name}`, root));
      } else if (schema.additionalProperties === false) {
        errors.push(`${path}: additional property ${name} is forbidden`);
      } else if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
        errors.push(...validateSchema(child, schema.additionalProperties, options, `${path}.${name}`, root));
      }
    }
  }
  return errors;
}

export function assertSchema(value, schemaName, schemas, label = schemaName) {
  const errors = validateSchema(value, schemas[schemaName], { schemas, root: schemas[schemaName] });
  if (errors.length) {
    const error = new Error(`${label} validation failed: ${errors.join("; ")}`);
    error.code = "SCHEMA_VALIDATION_FAILED";
    error.details = errors;
    throw error;
  }
}
