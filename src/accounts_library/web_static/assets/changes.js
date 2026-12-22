// "Changes": who moved, shared, trashed or permanently deleted something in this workspace.
import { api, buildDocUrl, esc, fmtShortTime, ledgerParam, state } from "./core.js";

const fmtPersonLabel = (person) => state.me?.person_labels?.[person] || person;
const quoted = (text) => `<b>${esc(text)}</b>`;

// One plain sentence per entry. Names of private accounts never reach this list.
export function changeSentenceHtml(c, personLabel = (p) => p) {
  const doc = c.subject
    ? c.openable ? `<a class="acct-link" href="${esc(buildDocUrl(c.document_id))}">${esc(c.subject)}</a>` : quoted(c.subject)
    : "a document";
  const at = c.account_name ? ` ${esc(c.account_name)}` : " an account";
  const person = quoted(personLabel(c.subject));
  switch (c.action) {
    case "trashed": return `moved ${doc} to Trash`;
    case "restored": return `restored ${doc} from Trash`;
    case "deleted": return c.actor === "system" ? `${doc} was deleted forever after its time in Trash` : `deleted ${doc} forever`;
    case "filed": return `filed ${doc} in${at}`;
    case "moved": return `moved ${doc}${c.detail ? ` from ${esc(c.detail)}` : ""} to${at}`;
    case "shared": return `shared ${doc} in${at}`;
    case "made_private": return `made ${doc} private`;
    case "moved_away": return `moved ${doc} to another workspace`;
    case "moved_in": return `moved ${doc} here from another workspace, into${at}`;
    case "member_role": return `gave ${person} the role ${esc(c.detail)}`;
    case "member_joined": return `joined as ${esc(c.detail)}`;
    case "member_left": return "left the workspace";
    case "member_removed": return `removed ${person} from the workspace`;
    case "household_connected": return "connected this workspace to Household Accounts";
    case "household_disconnected": return "disconnected this workspace from Household Accounts";
    case "household_included": return `included${at} in Household Accounts`;
    case "household_excluded": return `excluded${at} from Household Accounts`;
    default: return esc(c.action.replaceAll("_", " "));
  }
}

export function changeRowsHtml(changes, personLabel) {
  return changes.map((c) => `<tr>
      <td class="mono u-nowrap" title="${esc(c.at)}">${esc(fmtShortTime(c.at))}</td>
      <td>${c.actor === "system" ? `<span class="acct-meta">Automatic</span>` : esc(personLabel(c.actor))}</td>
      <td>${changeSentenceHtml(c, personLabel)}</td>
    </tr>`).join("");
}

export async function loadChanges(host) {
  if (!host) return;
  const seq = state.renderSeq;
  const page = (before) => api(`/api/events?${ledgerParam()}&view=changes&limit=20${before ? `&before=${before}` : ""}`);
  let data;
  try {
    data = await page(0);
  } catch {
    return; // the sync log around it reports access and network problems
  }
  if (seq !== state.renderSeq || !host.isConnected || !data?.changes?.length) return;
  host.innerHTML = `<h3 class="u-h3-mid">Changes</h3>
    <div class="table-scroll"><table class="coverage-table"><thead><tr><th>Time</th><th>Who</th><th>What</th></tr></thead><tbody></tbody></table></div>
    <div class="load-more-row"><button type="button" class="btn btn-xs hidden" id="changes-more">Show older changes</button></div>`;
  const more = host.querySelector("#changes-more");
  let last = 0;
  const append = (d) => {
    host.querySelector("tbody").insertAdjacentHTML("beforeend", changeRowsHtml(d.changes, fmtPersonLabel));
    last = d.changes.at(-1)?.id || last;
    more.classList.toggle("hidden", !d.has_more);
  };
  append(data);
  more.addEventListener("click", async () => {
    more.disabled = true;
    try {
      const next = await page(last);
      if (host.isConnected) append(next);
    } finally {
      more.disabled = false;
    }
  });
}
