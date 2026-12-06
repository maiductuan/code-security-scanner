// Safe Angular / DOM Counterparts

export class ProfileBannerSafeComponent {
  constructor(private readonly sanitizer: { bypassSecurityTrustHtml: (v: string) => string }) {}

  // 1. Static literal passed to bypassSecurityTrustHtml (not user-controlled)
  renderVerifiedBadgeSafe(): string {
    return this.sanitizer.bypassSecurityTrustHtml('<strong>Verified</strong>');
  }


  // 2. Safe textContent updates instead of document.write / outerHTML
  renderSafeBanner(el: HTMLElement, userBanner: string): void {
    el.textContent = userBanner;
  }
}
