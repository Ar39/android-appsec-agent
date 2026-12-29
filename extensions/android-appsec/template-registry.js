import fs from "node:fs";
import { assertSchema, loadSchemaRegistry, validateSchema } from "./schema.js";

const document = JSON.parse(fs.readFileSync(new URL("./hook-templates.json", import.meta.url), "utf8"));
const schemas = loadSchemaRegistry();
assertSchema(document, "hook-templates.schema.json", schemas, "Hook template registry");
export const hookTemplates = document.templates;
export const hookTemplateMap = new Map(hookTemplates.map((template) => [template.id, template]));

export function getHookTemplate(id) {
  const template = hookTemplateMap.get(id);
  if (!template || !["IMPLEMENTED", "PARTIAL"].includes(template.implementation_status)) {
    throw new Error(`Unsupported Hook Template: ${id}`);
  }
  return template;
}

export function fixedTemplateMethods(template) {
  return template.methods.filter((method) => !method.method.includes("{{")).map((method) => method.method);
}

export function validateTemplateParameters(template, parameters) {
  const errors = validateSchema(parameters, template.parameters, { schemas });
  if (errors.length) throw new Error(`${template.id} parameter validation failed: ${errors.join("; ")}`);
}
