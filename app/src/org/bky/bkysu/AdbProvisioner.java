package org.bky.bkysu;

import android.content.Context;

/** Persists the app-generated public key and 5555 settings, then proves loopback self-consistency. */
final class AdbProvisioner {
    private AdbProvisioner() {}

    static boolean provision(Context context, ShellTransport transport,
                             ActivationPipeline.Listener listener, boolean rootAlreadyVerified) {
        Context app = context.getApplicationContext();
        ActivationPipeline.Listener l = listener == null ? new ActivationPipeline.Listener() {
            @Override public void onLog(String message, int level) {}
            @Override public void onStage(int progress, String status, String detail, boolean failed) {}
        } : listener;
        try {
            AdbClient.Identity identity = AdbKeyStore.identity(app);
            if (!rootAlreadyVerified) {
                ShellTransport.ExecResult check = transport.exec("su -c 'id'", 15000);
                if (!(check.ok() && check.out.contains("uid=0(root)"))) {
                    l.onLog("本机 ADB 自洽配置跳过：当前通道没有原生 root（su 未返回 uid=0(root)）", ActivationPipeline.LOG_WARN);
                    return false;
                }
            }
            String script = LocalAdb.rootProvisionScript(identity);
            ShellTransport.ExecResult written = transport.exec("su -c " + ShellTransport.quote(script), 30000);
            boolean keyReported = written.out.contains("BKYSU_KEY=installed") || written.out.contains("BKYSU_KEY=already");
            boolean done = written.contains("BKYSU_PROVISION_DONE=1");
            if (done && keyReported) {
                String mode = written.out.contains("BKYSU_KEY=installed") ? "已追加" : "已存在（去重）";
                l.onLog("本机 ADB 公钥" + mode + "；已设置 persist/service 5555，开始回环复验…", ActivationPipeline.LOG_INFO);
            } else {
                l.onLog("写入公钥或开启 5555 的命令未完整返回（rc=" + written.code
                        + (written.timedOut ? "，超时" : "") + "），继续回环复验…", ActivationPipeline.LOG_WARN);
            }

            String last = "尚未连接";
            for (int attempt = 0; attempt < 12; attempt++) {
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    last = "复验被中断";
                    break;
                }
                LocalAdb.Probe probe = LocalAdb.probe(app, 4500);
                if (!probe.ok) {
                    last = probe.detail;
                    continue;
                }
                ShellTransport.ExecResult props = LocalAdb.exec(app,
                        "getprop persist.adb.tcp.port; getprop service.adb.tcp.port", 5000);
                String persist = "";
                String service = "";
                if (props.ok()) {
                    String[] lines = props.out.replace("\r", "").split("\\n");
                    persist = lines.length > 0 ? lines[0].trim() : "";
                    service = lines.length > 1 ? lines[1].trim() : "";
                }
                ShellTransport.ExecResult root = LocalAdb.exec(app, "su -c 'id'", 9000);
                boolean rooted = root.ok() && root.out.contains("uid=0(root)");
                if ("5555".equals(persist) && "5555".equals(service) && rooted) {
                    LocalAdb.markProvisioned(app);
                    l.onLog("本机 ADB 自洽配置通过：公钥已信任 · persist.adb.tcp.port=5555 · service.adb.tcp.port=5555 · 回环 su=uid 0(root)",
                            ActivationPipeline.LOG_OK);
                    return true;
                }
                last = "persist=" + (persist.isEmpty() ? "-" : persist)
                        + " service=" + (service.isEmpty() ? "-" : service)
                        + (rooted ? " · 回环 su 已 root" : " · 回环 su 未 root");
            }
            l.onLog("本机 ADB 持久化复验未通过（" + last + "）；未记录本机授权状态，下次开机自动守护不可用",
                    ActivationPipeline.LOG_WARN);
            return false;
        } catch (Throwable t) {
            l.onLog("本机 ADB 持久化异常：" + LocalAdb.shortMessage(t), ActivationPipeline.LOG_WARN);
            return false;
        }
    }
}
