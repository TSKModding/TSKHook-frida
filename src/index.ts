import "frida-il2cpp-bridge";

// UnityPlayerActivity loads Gadget before IL2CPP is ready.
async function start() {
    for (let attempt = 0; attempt < 200; attempt++) {
        if (Process.findModuleByName("libil2cpp.so") && !Il2Cpp.exports.getCorlib().isNull()) {
            // On Android 9, Unity 2021 can still throw Il2CppExceptionWrapper just after corlib appears.
            await new Promise(resolve => setTimeout(resolve, 3500));

            await import("./startup.js");
            return;
        }

        await new Promise(resolve => setTimeout(resolve, 50));
    }

    throw new Error("Timed out waiting for IL2CPP initialization");
}

start();
