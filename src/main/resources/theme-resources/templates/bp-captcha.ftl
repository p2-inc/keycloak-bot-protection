<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=true; section>
  <#if section = "header">
    ${msg("bpCaptchaTitle")}
  <#elseif section = "form">
    <form id="kc-bp-captcha-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
      <p class="${properties.kcLabelClass!}">${msg("bpCaptchaInstruction")}</p>
      <div class="${properties.kcFormGroupClass!}">
        <input class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}" name="continue" id="kc-bp-captcha-continue" type="submit" value="${msg("bpContinue")}"/>
      </div>
    </form>
  </#if>
</@layout.registrationLayout>
