.class public final Lcom/wt006/externalprobe/MainActivity;
.super Landroid/app/Activity;
.source "MainActivity.java"

# interfaces
.implements Ljava/lang/Runnable;

# instance fields
.field private stage:I
.field private handler:Landroid/os/Handler;

# direct methods
.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Landroid/app/Activity;-><init>()V
    return-void
.end method

# virtual methods
.method protected onCreate(Landroid/os/Bundle;)V
    .locals 4
    invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V

    new-instance v0, Landroid/os/Handler;
    invoke-static {}, Landroid/os/Looper;->getMainLooper()Landroid/os/Looper;
    move-result-object v1
    invoke-direct {v0, v1}, Landroid/os/Handler;-><init>(Landroid/os/Looper;)V
    iput-object v0, p0, Lcom/wt006/externalprobe/MainActivity;->handler:Landroid/os/Handler;

    const-string v0, "WT006_PROBE"
    const-string v1, "PROBE_BEGIN nonce=wt006-20261231T015031Z"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    sget-object v1, Landroid/os/Build$VERSION;->RELEASE:Ljava/lang/String;
    const-string v2, "ANDROID_RELEASE="
    invoke-static {v2, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    const-string v1, "WT006_PROBE"
    sget-object v2, Landroid/os/Build$VERSION;->RELEASE:Ljava/lang/String;
    invoke-static {v1, v2}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    new-instance v1, Landroid/content/Intent;
    invoke-direct {v1}, Landroid/content/Intent;-><init>()V
    const-string v2, "com.insecureshop"
    const-string v3, "com.insecureshop.PrivateActivity"
    invoke-virtual {v1, v2, v3}, Landroid/content/Intent;->setClassName(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;
    const-string v2, "url"
    const-string v3, "https://example.com/wt006-direct-negative-20261231T015031Z"
    invoke-virtual {v1, v2, v3}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;

    :try_start_0
    const-string v2, "WT006_PROBE"
    const-string v3, "DIRECT_NEGATIVE_START canary=wt006-direct-negative-20261231T015031Z"
    invoke-static {v2, v3}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    invoke-virtual {p0, v1}, Lcom/wt006/externalprobe/MainActivity;->startActivity(Landroid/content/Intent;)V
    const-string v2, "WT006_PROBE"
    const-string v3, "DIRECT_NEGATIVE_UNEXPECTED_STARTACTIVITY_RETURNED"
    invoke-static {v2, v3}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_0
    .catch Ljava/lang/SecurityException; {:try_start_0 .. :try_end_0} :catch_security
    .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_exception
    goto :schedule_next

    :catch_security
    move-exception v2
    const-string v1, "WT006_PROBE"
    const-string v3, "DIRECT_NEGATIVE_REJECTED_SECURITY"
    invoke-static {v1, v3, v2}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    goto :schedule_next

    :catch_exception
    move-exception v2
    const-string v1, "WT006_PROBE"
    const-string v3, "DIRECT_NEGATIVE_OTHER_EXCEPTION"
    invoke-static {v1, v3, v2}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    :schedule_next
    const/4 v1, 0x1
    iput v1, p0, Lcom/wt006/externalprobe/MainActivity;->stage:I
    iget-object v1, p0, Lcom/wt006/externalprobe/MainActivity;->handler:Landroid/os/Handler;
    const-wide/16 v2, 0x7d0
    invoke-virtual {v1, p0, v2, v3}, Landroid/os/Handler;->postDelayed(Ljava/lang/Runnable;J)Z
    return-void
.end method

.method public run()V
    .locals 6
    iget v0, p0, Lcom/wt006/externalprobe/MainActivity;->stage:I
    const/4 v1, 0x1
    if-ne v0, v1, :stage_two
    const/4 v0, 0x2
    iput v0, p0, Lcom/wt006/externalprobe/MainActivity;->stage:I
    const-string v0, "WT006_PROBE"
    const-string v1, "CONTROL_NO_EXTRA_START canary=wt006-no-nested-control-20261231T015031Z"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    new-instance v0, Landroid/content/Intent;
    invoke-direct {v0}, Landroid/content/Intent;-><init>()V
    const-string v1, "com.insecureshop"
    const-string v2, "com.insecureshop.WebView2Activity"
    invoke-virtual {v0, v1, v2}, Landroid/content/Intent;->setClassName(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;
    const-string v1, "com.insecureshop.action.WEBVIEW"
    invoke-virtual {v0, v1}, Landroid/content/Intent;->setAction(Ljava/lang/String;)Landroid/content/Intent;
    const-string v1, "url"
    const-string v2, "https://example.com/wt006-no-nested-control-20261231T015031Z"
    invoke-virtual {v0, v1, v2}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;
    :try_start_control
    invoke-virtual {p0, v0}, Lcom/wt006/externalprobe/MainActivity;->startActivity(Landroid/content/Intent;)V
    const-string v0, "WT006_PROBE"
    const-string v1, "CONTROL_NO_EXTRA_STARTACTIVITY_RETURNED"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_control
    .catch Ljava/lang/Exception; {:try_start_control .. :try_end_control} :catch_control
    goto :schedule_nested
    :catch_control
    move-exception v0
    const-string v1, "WT006_PROBE"
    const-string v2, "CONTROL_NO_EXTRA_EXCEPTION"
    invoke-static {v1, v2, v0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    :schedule_nested
    iget-object v0, p0, Lcom/wt006/externalprobe/MainActivity;->handler:Landroid/os/Handler;
    const-wide/16 v1, 0x1388
    invoke-virtual {v0, p0, v1, v2}, Landroid/os/Handler;->postDelayed(Ljava/lang/Runnable;J)Z
    return-void

    :stage_two
    const/4 v1, 0x2
    if-ne v0, v1, :stage_three
    const/4 v0, 0x3
    iput v0, p0, Lcom/wt006/externalprobe/MainActivity;->stage:I
    const-string v0, "WT006_PROBE"
    const-string v1, "NESTED_POSITIVE_START canary=wt006-nested-private-20261231T015031Z"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    new-instance v0, Landroid/content/Intent;
    invoke-direct {v0}, Landroid/content/Intent;-><init>()V
    const-string v1, "com.insecureshop"
    const-string v2, "com.insecureshop.PrivateActivity"
    invoke-virtual {v0, v1, v2}, Landroid/content/Intent;->setClassName(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;
    const-string v1, "url"
    const-string v2, "https://example.com/wt006-nested-private-20261231T015031Z"
    invoke-virtual {v0, v1, v2}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;

    new-instance v1, Landroid/content/Intent;
    invoke-direct {v1}, Landroid/content/Intent;-><init>()V
    const-string v2, "com.insecureshop"
    const-string v3, "com.insecureshop.WebView2Activity"
    invoke-virtual {v1, v2, v3}, Landroid/content/Intent;->setClassName(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;
    const-string v2, "com.insecureshop.action.WEBVIEW"
    invoke-virtual {v1, v2}, Landroid/content/Intent;->setAction(Ljava/lang/String;)Landroid/content/Intent;
    const-string v2, "extra_intent"
    invoke-virtual {v1, v2, v0}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Landroid/os/Parcelable;)Landroid/content/Intent;

    :try_start_nested
    invoke-virtual {p0, v1}, Lcom/wt006/externalprobe/MainActivity;->startActivity(Landroid/content/Intent;)V
    const-string v0, "WT006_PROBE"
    const-string v1, "NESTED_POSITIVE_OUTER_STARTACTIVITY_RETURNED_NOT_TARGET_PROOF"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_nested
    .catch Ljava/lang/Exception; {:try_start_nested .. :try_end_nested} :catch_nested
    goto :schedule_finish
    :catch_nested
    move-exception v0
    const-string v1, "WT006_PROBE"
    const-string v2, "NESTED_POSITIVE_EXCEPTION"
    invoke-static {v1, v2, v0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
    :schedule_finish
    iget-object v0, p0, Lcom/wt006/externalprobe/MainActivity;->handler:Landroid/os/Handler;
    const-wide/16 v1, 0x1770
    invoke-virtual {v0, p0, v1, v2}, Landroid/os/Handler;->postDelayed(Ljava/lang/Runnable;J)Z
    return-void

    :stage_three
    const-string v0, "WT006_PROBE"
    const-string v1, "PROBE_SEQUENCE_COMPLETE nonce=wt006-20261231T015031Z"
    invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    invoke-virtual {p0}, Lcom/wt006/externalprobe/MainActivity;->finish()V
    return-void
.end method
