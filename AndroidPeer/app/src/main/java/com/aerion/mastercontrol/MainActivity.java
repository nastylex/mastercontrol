package com.aerion.mastercontrol;

import android.app.Activity;
import android.os.Bundle;
import android.graphics.Color;
import android.text.InputType;
import android.view.View;
import android.widget.*;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;
import java.io.InputStream;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import javax.net.ssl.*;
import org.json.JSONObject;

public class MainActivity extends Activity {
    private EditText ip, fingerprint, pairing;
    private TextView state, output;
    private Button connect, status, notepad, calc;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private String host, pin, token;
    private static final int RED = 0xFFFF4B57, PURPLE = 0xFFC49AFF;
    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        ScrollView scroll = new ScrollView(this);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(32, 40, 32, 40);
        panel.setBackgroundColor(0xFF100E16);
        scroll.addView(panel);
        setContentView(scroll);
        TextView brand = new TextView(this);
        brand.setText("AERION / MASTER CONTROL"); brand.setTextSize(25); brand.setTextColor(Color.WHITE);
        panel.addView(brand);
        state = new TextView(this); state.setText("LEVEL ONE / PEER OFFLINE"); state.setTextColor(RED);
        panel.addView(state);
        ip = field(panel, "Windows private LAN IP", false);
        fingerprint = field(panel, "Certificate SHA-256 (64 hex)", false);
        pairing = field(panel, "One-time pairing code", true);
        connect = button(panel, "Authorize Level Two", () -> pair());
        status = button(panel, "System status", () -> command("status"));
        notepad = button(panel, "Open Notepad", () -> command("notepad"));
        calc = button(panel, "Open Calculator", () -> command("calculator"));
        button(panel, "Disconnect", () -> {
            token = null; state.setText("LEVEL ONE / PEER OFFLINE"); state.setTextColor(RED);
            enableActions(false); output.setText("Disconnected locally. Stop Windows Core to revoke its token.");
        });
        output = new TextView(this); output.setTextColor(Color.WHITE); output.setTextSize(15);
        panel.addView(output); enableActions(false);
    }
    private EditText field(LinearLayout p, String hint, boolean secret) {
        EditText e = new EditText(this); e.setHint(hint); e.setSingleLine(true);
        e.setInputType(InputType.TYPE_CLASS_TEXT | (secret ? InputType.TYPE_TEXT_VARIATION_PASSWORD : InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS));
        p.addView(e); return e;
    }
    private Button button(LinearLayout p, String text, Runnable action) {
        Button b = new Button(this); b.setText(text); b.setOnClickListener(v -> action.run()); p.addView(b); return b;
    }
    private void enableActions(boolean on) { status.setEnabled(on); notepad.setEnabled(on); calc.setEnabled(on); connect.setEnabled(!on); }
    private static boolean privateIp(String s) {
        String[] a = s.split("\\.", -1);
        if (a.length != 4) return false;
        int[] n = new int[4];
        try { for (int i=0;i<4;i++) { if (!a[i].matches("0|[1-9][0-9]{0,2}")) return false; n[i]=Integer.parseInt(a[i]); if(n[i]>255)return false; } }
        catch (NumberFormatException e) { return false; }
        return n[0]==10 || (n[0]==172 && n[1]>=16 && n[1]<=31) || (n[0]==192 && n[1]==168);
    }
    private void pair() {
        String h=ip.getText().toString().trim(), p=fingerprint.getText().toString().replace(" ", "").replace(":", "").toUpperCase(Locale.ROOT);
        String code=pairing.getText().toString().trim().toUpperCase(Locale.ROOT);
        if (!privateIp(h) || !p.matches("[0-9A-F]{64}") || !code.matches("[0-9A-F]{32}")) { output.setText("Enter the exact private IP, fingerprint and pairing code from Windows."); return; }
        connect.setEnabled(false); output.setText("Pairing securely...");
        worker.execute(() -> {
            try {
                JSONObject res = request(h,p,null,"/pair",new JSONObject().put("code",code));
                String t=res.getString("token");
                runOnUiThread(() -> { host=h; pin=p; token=t; pairing.setText(""); state.setText("LEVEL TWO / PAIRED"); state.setTextColor(PURPLE); enableActions(true); output.setText("Secure LAN session established."); });
            } catch(Exception e) { runOnUiThread(() -> {connect.setEnabled(true); output.setText("Pairing failed. Check IP, certificate, code and firewall.");}); }
        });
    }
    private void command(String action) {
        String h=host,p=pin,t=token; if(t==null)return;
        output.setText("Sending "+action+"...");
        worker.execute(() -> {
            try {
                JSONObject res=request(h,p,t,"/command",new JSONObject().put("action",action));
                runOnUiThread(() -> { if(t.equals(token)) output.setText(res.toString()); });
            } catch(Exception e) { runOnUiThread(() -> {if(t.equals(token)) output.setText("Request failed. Check Windows Core connection.");}); }
        });
    }
    private static byte[] hex(String s) {
        byte[] b=new byte[s.length()/2];
        for(int i=0;i<b.length;i++) b[i]=(byte)Integer.parseInt(s.substring(i*2,i*2+2),16);
        return b;
    }
    private static JSONObject request(String h,String p,String t,String path,JSONObject body) throws Exception {
        byte[] expected=hex(p);
        X509TrustManager tm=new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers(){return new X509Certificate[0];}
            public void checkClientTrusted(X509Certificate[] c,String a) throws CertificateException {throw new CertificateException("Client cert unsupported");}
            public void checkServerTrusted(X509Certificate[] c,String a) throws CertificateException {
                try {
                    if(c==null || c.length==0)throw new CertificateException("No certificate");
                    c[0].checkValidity();
                    if(!MessageDigest.isEqual(expected,MessageDigest.getInstance("SHA-256").digest(c[0].getEncoded())))
                        throw new CertificateException("Certificate pin mismatch");
                } catch(CertificateException e){throw e;} catch(Exception e){throw new CertificateException(e);}
            }
        };
        SSLContext ssl=SSLContext.getInstance("TLS"); ssl.init(null,new TrustManager[]{tm},new SecureRandom());
        HttpsURLConnection conn=(HttpsURLConnection)new URL("https://"+h+":7443"+path).openConnection(java.net.Proxy.NO_PROXY);
        try {
            conn.setSSLSocketFactory(ssl.getSocketFactory()); // Default hostname verifier checks the IP SAN.
            conn.setInstanceFollowRedirects(false); conn.setConnectTimeout(5000); conn.setReadTimeout(5000);
            conn.setRequestMethod("POST"); conn.setDoOutput(true); conn.setRequestProperty("Content-Type","application/json");
            if(t!=null)conn.setRequestProperty("Authorization","Bearer "+t);
            try(java.io.OutputStream out=conn.getOutputStream()){out.write(body.toString().getBytes(StandardCharsets.UTF_8));}
            if(conn.getResponseCode()!=200)throw new java.io.IOException("HTTP "+conn.getResponseCode());
            try(InputStream in=conn.getInputStream(); java.io.ByteArrayOutputStream data=new java.io.ByteArrayOutputStream()){
                byte[] buf=new byte[1024]; int n; while((n=in.read(buf))!=-1){if(data.size()+n>65536)throw new java.io.IOException("Response too large");data.write(buf,0,n);}
                return new JSONObject(new String(data.toByteArray(),StandardCharsets.UTF_8));
            }
        } finally {conn.disconnect();}
    }
    @Override protected void onDestroy(){token=null; worker.shutdownNow(); super.onDestroy();}
}
