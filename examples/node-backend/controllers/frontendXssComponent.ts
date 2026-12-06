// Angular / DOM XSS Benchmark Cases (SEC-XSS-002 & SEC-XSS-001)

export class ProfileBannerComponent {
  constructor(private readonly sanitizer: { bypassSecurityTrustHtml: (v: string) => string }) {}

  // 1. Angular DomSanitizer bypass on dynamic value (SEC-XSS-002)
  renderUnsafeBio(userBio: string): string {
    return this.sanitizer.bypassSecurityTrustHtml(userBio);
  }


  // 2. Direct document.write XSS (SEC-XSS-001)
  writeUnsafeBanner(userBanner: string): void {
    document.write(userBanner);
  }


  // 3. Direct outerHTML assignment XSS (SEC-XSS-001)
  injectUnsafeMarkup(el: HTMLElement, userMarkup: string): void {
    el.outerHTML = userMarkup;
  }
}
