"use client";

import { CheckIcon } from "lucide-react";

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import type { NotificationFilter } from "@/lib/types";

// asText / inputType are value helpers local to this file (tightly coupled to control rendering); they are not in channel-fields.
import { type FieldDef, type FieldKind, SEVERITY_OPTIONS } from "./channel-fields";

// asText renders any config value as a string usable in an input.
// config comes from JSON, so values may be string / number / boolean / array / null;
// this only cares about "can it go into a text box", while buildConfig handles the actual serialization.
function asText(v: unknown): string {
  if (typeof v === "string") return v;
  if (v === null || v === undefined) return "";
  return String(v);
}

// inputType maps a field kind to the input's type attribute.
function inputType(kind: FieldKind): "text" | "password" | "number" {
  if (kind === "password") return "password";
  if (kind === "number") return "number";
  return "text";
}

// ConfigField renders the appropriate control for a field definition.
//
// Masked fields are the one subtlety here: the input does **not** display the masked value itself, only a
// "Saved" hint. This keeps the UI to a single rule — text in the box means the user entered it,
// an empty box means an empty value. Putting "__masked__:…abc123" into the input would make users think
// it is placeholder text they need to delete, and more likely to accidentally clear credentials.
export function ConfigField({
  def,
  value,
  isSecret,
  onChange,
}: {
  def: FieldDef;
  value: unknown;
  isSecret: boolean;
  onChange: (v: unknown) => void;
}) {
  const { t: translate } = useLiveTranslation();
  const help = def.help
    ? translate(def.help, {
        variables: "{{.Title}} {{.Batch}} {{.Count}} {{.HomeURL}} {{.SentAt}}",
        fields: ".Name/.VulnClass/.Severity/.Summary/.Assets/.DetailURL/.StatusLabel",
        jsonExample: "{{json .Xxx}}",
        rawExample: "{{.Xxx}}",
      })
    : undefined;
  const id = `n-cfg-${def.key}`;
  const raw = asText(value);
  // The masked value echoed by the backend: like "__masked__:…abc123", whose tail is a recognizable fragment of the original.
  const masked = isSecret && raw.startsWith("__masked__");
  const maskedTail = masked ? (raw.split("…")[1] ?? "") : "";

  if (def.kind === "switch") {
    return (
      <div className="flex items-center gap-2 text-sm">
        <Switch checked={value === true} onCheckedChange={onChange} aria-label={translate(def.label)} />
        {translate(def.label)}
        {help && <span className="text-muted-foreground">({help})</span>}
      </div>
    );
  }

  if (def.kind === "select") {
    return (
      <div className="grid gap-2">
        <Label>{translate(def.label)}</Label>
        <Select value={raw || def.options?.[0]?.value} onValueChange={onChange}>
          <SelectTrigger>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {(def.options ?? []).map((o) => (
              <SelectItem key={o.value} value={o.value}>
                {translate(o.label)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
    );
  }

  // Dispatch controls by field kind. An if chain instead of nested ternaries, because four controls are distinguished here,
  // and three levels of ternaries already force you to stop and count parentheses.
  function control() {
    if (def.kind === "textarea" || def.kind === "kv") {
      return (
        <Textarea
          id={id}
          className="font-mono"
          placeholder={def.placeholder}
          value={masked ? "" : raw}
          onChange={(e) => onChange(e.target.value)}
        />
      );
    }
    if (def.kind === "list") {
      return (
        <Input
          id={id}
          value={Array.isArray(value) ? (value as string[]).join(", ") : raw}
          onChange={(e) => onChange(e.target.value)}
          placeholder={def.placeholder}
        />
      );
    }
    return (
      <Input
        id={id}
        className={def.kind === "text" ? "font-mono" : ""}
        type={inputType(def.kind)}
        placeholder={def.placeholder}
        value={masked ? "" : raw}
        onChange={(e) => onChange(e.target.value)}
      />
    );
  }

  const hint = masked ? (
    <p className="text-muted-foreground flex items-center gap-1 text-xs">
      <CheckIcon className="size-3" />
      {translate("notify.maskedHint", { tail: maskedTail ? translate("notify.maskedTail", { tail: maskedTail }) : "" })}
    </p>
  ) : (
    help && <p className="text-muted-foreground text-xs">{help}</p>
  );

  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{translate(def.label)}</Label>
      {control()}
      {hint}
    </div>
  );
}

// FilterSummary summarizes the filter into one line so the card shows what this channel pushes without expanding.
export function FilterSummary({ filter }: { filter: NotificationFilter }) {
  const { t: translate } = useLiveTranslation();
  const parts: string[] = [];
  if (filter.min_severity) {
    parts.push(translate(SEVERITY_OPTIONS.find((o) => o.value === filter.min_severity)?.label ?? filter.min_severity));
  }
  if (filter.vulnclass_include?.length)
    parts.push(translate("notify.includeWords", { count: filter.vulnclass_include.length }));
  if (filter.vulnclass_exclude?.length)
    parts.push(translate("notify.excludeWords", { count: filter.vulnclass_exclude.length }));
  if (filter.task_ids?.length) parts.push(translate("notify.tasks", { count: filter.task_ids.length }));
  if (filter.asset_ids?.length) parts.push(translate("notify.assets", { count: filter.asset_ids.length }));
  if (filter.on_status_change) parts.push(translate("notify.withStatusChanges"));
  if (parts.length === 0) {
    return <p className="text-muted-foreground text-sm">{translate("notify.allFindings")}</p>;
  }
  return <p className="text-muted-foreground text-sm">{parts.join(" · ")}</p>;
}
