# TSKHook-frida

### 利用Frida/[BepInEx on Android](https://github.com/EveFC/BepInEx.Android)實裝[TSKHook](https://github.com/TSKModding/TSKHook)的翻譯功能
### 只適用於Android 64bit裝置 (請注意: 不支援模擬器)

## 下載

[Releases](https://github.com/TSKModding/TSKHook-frida/releases)

請先移除官方DMM版本，再安裝此版本即可使用。

### *注意*

### **目前有3個不同版本**

#### 第一個為主要版本，檔名只帶有`translation`

使用frida 17編譯而成，針對Android的新版ART變動 (Android>=12)

理論上，小於Android 12的裝置都能使用，除非廠商魔改過系統而導致無法使用，例如：小米? (遠離小米!)

前身使用Frida Java API編寫而成，現時使用C#自帶的HTTP Request API

理論上，C# HTTP Request API比Frida Java API更穩定

前者只會受到遊戲核心更新所影響，而後者則被ART更新所影響

由於後者是涉及Android底層，所以前者的修復會比後者容易得多

#### 第二個帶有v16的版本

使用frida 16編譯而成，舊裝置理論上沒有問題，較新的Android可能會無法使用

**如果你是使用Android 14以下的裝置，可以先嘗試第二個版本能不能開啟**

**目前只能用第二個版本的用戶：**

[Android ART](https://source.android.com/docs/core/ota/modular-system/art?hl=zh-tw)是由Google透過Play Store或者廠商透過每月安全性更新推送到用戶裝置上，所以每部裝置都有可能不同

你可能在某天突然用不到第二個版本，這是因為新版ART導致

這時候只能轉用上面的版本

你可以使用以下 adb 指令查看裝置當前的ART版本，adb使用方法請自行Google

`adb shell pm dump com.google.android.art | findstr version`

當兩者皆無法使用時，請到[Discord群](https://discord.gg/XAgHS4zAAk)回報，總之切勿抱有期望，只能說愛莫能助。

#### 第三個為BepInEx on Android版本，檔名帶有`bepinex`

**目前為實驗性版本，以測試BepInEx on Android方案的可行性。**

理論上支援Android 9及以上(魔改廠商例外)。

如果無法使用，請到[Discord群](https://discord.gg/XAgHS4zAAk)回報並提供錯誤報告(`BepInEx-report.txt`)。

開啟遊戲時可選擇儲存空間模式：
- **共用儲存空間（建議）**：Android 11以上允許「所有檔案存取權」（Android 9–10允許儲存空間權限），檔案會放在內部儲存空間的`BepInEx_Android/jp.co.fanzagames.twinklestarknightsx_a/BepInEx/`（完整路徑為`/storage/emulated/0/BepInEx_Android/jp.co.fanzagames.twinklestarknightsx_a/BepInEx/`）。發生閃退時，**重新開啟遊戲一次**即可在該資料夾內取得`BepInEx-report.txt`，也方便自行查看log或設定檔。
- **私有儲存空間（不需權限）**：檔案會放在`Android/data/jp.co.fanzagames.twinklestarknightsx_a/files/BepInEx/`（新版Android較難直接進入，且之後每次開啟遊戲都會再次詢問儲存空間）。即使使用私有模式，仍可在閃退後重開遊戲的提示視窗點選**Share report**／**Save**，或長按遊戲圖示選擇**Crash report**直接匯出錯誤報告。

**當測試一段時間後，沒發現大問題的話，BepInEx on Android將會成為主要版本，並正式取代frida版本。**

## 編譯

#### 前置需求  
```
Java
Apktool
Python
Node
Frida-gadget (放進frida/gadget-android-arm64.so)
Android SDK Build Tools (需要在$PATH中)
```

```shell
npm i
pip install -r requirements.txt
python build.py
```
