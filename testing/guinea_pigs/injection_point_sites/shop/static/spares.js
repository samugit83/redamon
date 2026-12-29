const form = document.getElementById("finder");
const table = document.getElementById("results");

async function lookUp() {
  const term = document.getElementById("term").value;
  const answer = await fetch("/api/spares/search", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ term: term }),
  });
  const data = await answer.json();
  document.getElementById("count").textContent = (data.count || 0) + " found";
  table.replaceChildren(...(data.results || []).map((line) => {
    const row = document.createElement("tr");
    for (const value of Object.values(line)) {
      row.insertCell().textContent = value;
    }
    return row;
  }));
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  lookUp();
});
lookUp();
