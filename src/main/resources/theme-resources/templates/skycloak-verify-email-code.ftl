<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=true; section>
    <#if section = "header">
        ${msg("verifyEmailCodeTitle")}
    <#elseif section = "form">
        <#if codeActive!false>
            <p class="instruction">
                ${msg("verifyEmailCodeInstruction", email!"")}
            </p>
            <p class="instruction">
                ${msg("verifyEmailCodeExpiryInfo", expirationMinutes!10)}
            </p>
        </#if>
        <form id="kc-verify-email-code-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
            <div class="${properties.kcFormGroupClass!}">
                <label for="code" class="${properties.kcLabelClass!}">${msg("verifyEmailCodeLabel")}</label>
                <input type="text"
                       id="code"
                       name="code"
                       inputmode="numeric"
                       autocomplete="one-time-code"
                       autofocus
                       maxlength="${codeLength!6}"
                       class="${properties.kcInputClass!}"/>
            </div>
            <div id="kc-form-buttons" class="${properties.kcFormGroupClass!} ${properties.kcFormButtonsClass!}">
                <input type="submit"
                       value="${msg("verifyEmailCodeSubmit")}"
                       class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}"/>
            </div>
            <div id="kc-form-options" class="${properties.kcFormGroupClass!}">
                <button type="submit"
                        name="resend"
                        value="true"
                        formnovalidate
                        class="${properties.kcButtonClass!} ${properties.kcButtonDefaultClass!} ${properties.kcButtonBlockClass!}">
                    ${msg("verifyEmailCodeResend")}
                </button>
            </div>
        </form>
    </#if>
</@layout.registrationLayout>
