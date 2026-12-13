const stamp = document.querySelector("time");
if (stamp && Date.now() - Date.parse(stamp.dateTime) > 48 * 3600000) {
  document.querySelector("#fresh").prepend("Stale snapshot · ");
}
