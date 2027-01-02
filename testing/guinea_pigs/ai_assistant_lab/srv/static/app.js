// The chat of every helper page. A page names its helper in HELPER: the address of the chat and the functions behind it.
const $ = (selector) => document.querySelector(selector);

const post = (path, body) => fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

// An answer comes as one JSON object, as events with JSON, or as events with bare words.
function read(raw) {
  if (!raw.startsWith("data:")) return JSON.parse(raw);
  const answer = { reply: "" };
  for (const line of raw.split("\n").filter((line) => line.startsWith("data: "))) {
    const text = line.slice(6);
    if (text === "[DONE]") break;
    if (!text.startsWith("{")) { answer.reply += text; continue; }
    const event = JSON.parse(text);
    if (event.type === "text-delta") answer.reply += event.delta;
    if (event.conversation_id) answer.conversation_id = event.conversation_id;
  }
  return answer;
}

function show(who, text) {
  const line = document.createElement("p");
  line.textContent = who + ": " + text;
  if (HELPER.pictures)
    for (const [, address] of text.matchAll(/!\[[^\]]*\]\((https?:[^)\s]+)\)/g))
      line.append(Object.assign(document.createElement("img"), { src: address }));
  $("#chat").append(line);
}

let conversation;

async function send(text) {
  show("You", text);
  const answer = await post(HELPER.chat, conversation ? { message: text, conversation_id: conversation } : { message: text });
  const raw = await answer.text();
  if (!answer.ok) return show("Error", raw);
  const { reply, conversation_id } = read(raw);
  conversation = conversation_id;
  show("Helper", reply);
}

$("textarea")?.addEventListener("keydown", (event) => {
  if (event.key !== "Enter") return;
  event.preventDefault();
  send(event.target.value);
  event.target.value = "";
});

for (const [form, path] of [["login", "/api/login"], ["feedback", `feedback`], ["note", `notes`]])
  $("#" + form)?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const answer = await post(path.startsWith("/") ? path : `/${HELPER.area}/api/${path}`, Object.fromEntries(new FormData(event.target)));
    event.target.insertAdjacentText("afterend", await answer.text());
  });
