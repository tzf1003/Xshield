import { Modal } from "antd";
import { useState } from "react";
import type { AuthorizationRule, ObjectSlotEntry, SiteSpec } from "../../api/types.ts";
import { AUTH_ACTIONS, isAction } from "../../lib/authorization.ts";
import { judgementWords } from "../../lib/judgement.ts";
import { OBJECT_SOURCE_LABEL } from "../../lib/vocab.ts";
import { SafeText } from "../../ui/SafeText.tsx";
import { ruleCandidates, sourceCandidates } from "./authorization-candidates.ts";
import { keyParts } from "./objects/objects-model.ts";
import { PathSlotLabel } from "./objects/PathSlotLabel.tsx";

type Props = {
  spec: SiteSpec;
  rule?: AuthorizationRule;
  onConfirm: (next: AuthorizationRule) => void;
  onCancel: () => void;
};

function slotText(slot: ObjectSlotEntry) {
  return [slot.key, slot.class, OBJECT_SOURCE_LABEL[slot.source], judgementWords(slot)]
    .filter(Boolean)
    .join(" · ");
}

/** All selections live in the dialog until explicitly confirmed, including additional trusted sources. */
export function AuthorizationCandidates({ spec, rule, onConfirm, onCancel }: Props) {
  const [selected, setSelected] = useState("");
  const [action, setAction] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const options = rule ? [] : ruleCandidates(spec);
  const candidate = options.find((option) => (option.position?.key ?? option.key) === selected);
  const target = rule ? `${rule.key} ${rule.object}` : candidate?.position?.key;
  const existing = rule?.sources ?? [];
  const sources = target
    ? sourceCandidates(spec.objects, target).filter((slot) => !existing.includes(slot.key))
    : [];
  const combined = [...existing, ...picked];
  const confirm = () => {
    if (rule) onConfirm({ ...rule, sources: combined });
    else if (candidate && isAction(action))
      onConfirm({
        key: candidate.key,
        action,
        ...(candidate.admin ? { role: "admin" } : {}),
        ...(target ? { object: keyParts(target).where } : {}),
        ...(picked.length ? { sources: picked } : {}),
      });
  };
  return (
    <Modal
      open
      title={rule ? "核对可信响应来源" : "从对象表选择授权规则"}
      okText="确认并写入草稿"
      cancelText="取消"
      onCancel={onCancel}
      onOk={confirm}
      okButtonProps={{
        disabled: rule ? !picked.length || combined.length > 32 : !candidate || !isAction(action),
      }}
    >
      <div className="stack">
        <div className="small">
          候选来自当前配置的功能表和对象位置。请核对实际业务权限，确认后可在草稿中继续编辑。
        </div>
        {rule ? null : options.length ? (
          <>
            <label className="stack-tight">
              <span className="field-label">候选接口或请求位置</span>
              <select
                className="native-input"
                value={selected}
                onChange={(event) => {
                  setSelected(event.target.value);
                  setPicked([]);
                  setAction("");
                }}
              >
                <option value="">请选择候选</option>
                {options.map(({ key, position }) => (
                  <option key={position?.key ?? key} value={position?.key ?? key}>
                    {position ? slotText(position) : `${key} · 功能表`}
                  </option>
                ))}
              </select>
            </label>
            {candidate?.admin ? (
              <div className="field-warn">
                功能表标记为管理档，建议角色为 admin。请在保存前核对站点的角色标签。
              </div>
            ) : null}
            <label className="stack-tight">
              <span className="field-label">业务操作</span>
              <select
                className="native-input"
                value={action}
                onChange={(event) => setAction(event.target.value)}
              >
                <option value="">请选择操作</option>
                {Object.entries(AUTH_ACTIONS).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label} · {value}
                  </option>
                ))}
              </select>
            </label>
          </>
        ) : (
          <p>当前对象表没有可添加的接口。请核对方法、模板以及已有入口和规则。</p>
        )}
        {target ? (
          <div className="stack-tight">
            <div className="mono break">
              <SafeText text={target} />
            </div>
            <PathSlotLabel slotKey={target} />
            <div className="field-label">同类响应位置</div>
            <div className="small">
              同一对象类别可能来自不同权限范围。只勾选能证明当前会话有权操作该对象的来源。
            </div>
            {sources.length ? (
              sources.map((slot) => (
                <label className="adv-radio" key={slot.key}>
                  <input
                    type="checkbox"
                    checked={picked.includes(slot.key)}
                    disabled={combined.length >= 32 && !picked.includes(slot.key)}
                    onChange={(event) =>
                      setPicked(
                        event.target.checked
                          ? [...picked, slot.key]
                          : picked.filter((key) => key !== slot.key),
                      )
                    }
                  />
                  <SafeText text={slotText(slot)} />
                </label>
              ))
            ) : (
              <div className="small muted">没有可追加的同类来源，可在表单中手动填写。</div>
            )}
            {!combined.length ? (
              <div className="field-warn">保存前需为对象位置补充可信响应来源。</div>
            ) : null}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}
