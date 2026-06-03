const token = "demo-token";
const command = window.location.hash.substring(1);

document.body.innerHTML = command;
document.write(command);
document.body.insertAdjacentHTML("beforeend", command);

eval(command);
Function(command);

localStorage.setItem("jwt", token);
sessionStorage.setItem("session_token", token);

fetch("http://example.local/api");
