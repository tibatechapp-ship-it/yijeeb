"use strict";
/* بوابة السياسات (Policy Guard) — الطبقة الحتمية الإلزامية.
   لا قرار نموذج هنا: الفحص قواعدي بحت (وجود الأداة + صلاحية).
   كل تنفيذ يمر عبر هذه الطبقة قبل لمس أي أداة — لا استثناءات.
   (نفس عقود wakil core/policy.py) */
const { ToolResult } = require("./models");

class GuardDecision {
  constructor(allowed, requires_approval = false, reasons = []) {
    this.allowed = allowed;
    this.requires_approval = requires_approval;
    this.reasons = reasons;
  }
}

class PolicyGuard {
  constructor(registry) {
    this.registry = registry;
  }

  decide(toolName, user /* UserIdentity */, _args = null) {
    const tool = this.registry.get(toolName);
    if (!tool) {
      return new GuardDecision(false, false, ["أداة غير معروفة: " + toolName]);
    }
    const contract = tool.contract;
    const reasons = [];

    if (contract.permission != null && !user.has(contract.permission)) {
      reasons.push("صلاحية ناقصة: " + contract.permission);
      return new GuardDecision(false, false, reasons);
    }

    // TYB-12: استثناء قراءة محدود ومحفور في البوابة الحتمية نفسها — schedule.manage بعملية
    // list نقية (بلا نص/وقت/إجراء/معرف إلغاء) استعلام قراءة للمُجيب نفسه فلا موافقة عليه؛
    // create/cancel يبقيان خلف الموافقة الإلزامية كما هما.
    const args = _args && typeof _args === "object" ? _args : null;
    const pureList = contract.name === "schedule.manage"
      && String((args && args.op) || "list") === "list"
      && !(args && (args.text || args.at_ms || args.action || args.schedule_id));
    const needsApproval = pureList ? false : contract.requires_approval === true;

    return new GuardDecision(true, needsApproval, reasons);
  }

  // شرح قراري (للوكيل التقريري policy) — وصف العقد بلا أي تنفيذ
  explain(toolName) {
    const tool = this.registry.get(toolName);
    if (!tool) return ToolResult({ success: false, error: "أداة غير معروفة: " + toolName });
    const c = tool.contract;
    return ToolResult({
      success: true,
      data: {
        tool: c.name,
        description: c.description,
        permission: c.permission,
        requires_approval: c.requires_approval === true,
        approval_note: c.name === "schedule.manage" ? "استثناء TYB-12: op=list النقية بلا موافقة — create/cancel بالموافقة الإلزامية" : undefined,
        input_schema: c.input_schema,
        result_display: c.result_display,
        note: "بوابة حتمية: الصلاحية تُفحص قبل التنفيذ، والموافقة تُفرض من العقد لا من اقتراح الوكيل.",
      },
    });
  }
}

module.exports = { PolicyGuard, GuardDecision };
