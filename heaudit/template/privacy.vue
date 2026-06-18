<!--
  Heaudit Auto-generated 隐私政策模板
  生成时间: {{GENERATED_AT}}
  项目: {{PROJECT_NAME}}
  依据: 《中华人民共和国个人信息保护法》第17条
-->
<template>
  <view class="privacy-container">
    <view class="header">
      <text class="title">隐私政策</text>
      <text class="update-date">更新日期：{{UPDATE_DATE}}</text>
    </view>

    <view class="section">
      <text class="section-title">一、信息收集</text>
      <text class="section-body">我们仅收集实现产品功能所必需的个人信息，具体包括：</text>
      <text class="list-item">• 设备标识符（用于区分用户）</text>
      <text class="list-item">• 用户主动提供的信息（如昵称、头像）</text>
      <text class="list-item">• 服务日志信息（访问时间、功能使用记录）</text>
    </view>

    <view class="section">
      <text class="section-title">二、信息使用</text>
      <text class="section-body">我们收集的信息仅用于以下目的：</text>
      <text class="list-item">• 提供和优化产品功能</text>
      <text class="list-item">• 保障服务安全和稳定运行</text>
      <text class="list-item">• 响应您的请求和反馈</text>
    </view>

    <view class="section">
      <text class="section-title">三、信息存储与保护</text>
      <text class="section-body">您的个人信息存储于中国境内，我们采取以下安全措施：</text>
      <text class="list-item">• 数据传输使用HTTPS加密</text>
      <text class="list-item">• 数据库访问权限最小化</text>
      <text class="list-item">• 定期安全审计</text>
    </view>

    <view class="section">
      <text class="section-title">四、您的权利</text>
      <text class="section-body">根据《个人信息保护法》，您享有以下权利：</text>
      <text class="list-item">• 查阅、更正您的个人信息</text>
      <text class="list-item">• 删除您的个人信息</text>
      <text class="list-item">• 撤回同意</text>
      <text class="list-item">• 注销账号</text>
    </view>

    <view class="section">
      <text class="section-title">五、第三方共享</text>
      <text class="section-body">我们仅在以下情形共享您的信息：</text>
      <text class="list-item">• 微信开放平台（小程序基础服务）</text>
      <text class="list-item">• 法律法规要求的披露</text>
      <text class="list-item">• 经您明确同意后的共享</text>
    </view>

    <view class="section">
      <text class="section-title">六、联系我们</text>
      <text class="section-body">如对本隐私政策有任何疑问，请通过以下方式联系我们：</text>
      <text class="list-item">• 邮箱：{{CONTACT_EMAIL}}</text>
      <text class="list-item">• 运营主体：{{OPERATOR_NAME}}</text>
    </view>

    <view class="footer">
      <text class="disclaimer">本隐私政策依据《中华人民共和国个人信息保护法》制定</text>
    </view>
  </view>
</template>

<script>
export default {
  data() {
    return {
      title: '隐私政策'
    }
  },
  onLoad() {
    wx.setNavigationBarTitle({ title: '隐私政策' })
  }
}
</script>

<style>
.privacy-container {
  padding: 30rpx;
  line-height: 1.8;
}
.header {
  text-align: center;
  margin-bottom: 40rpx;
}
.title {
  font-size: 36rpx;
  font-weight: bold;
}
.update-date {
  font-size: 24rpx;
  color: #999;
  margin-top: 10rpx;
}
.section {
  margin-bottom: 30rpx;
}
.section-title {
  font-size: 30rpx;
  font-weight: bold;
  display: block;
  margin-bottom: 10rpx;
}
.section-body {
  font-size: 28rpx;
  color: #333;
  display: block;
}
.list-item {
  font-size: 26rpx;
  color: #555;
  display: block;
  margin-left: 20rpx;
}
.footer {
  text-align: center;
  margin-top: 60rpx;
}
.disclaimer {
  font-size: 22rpx;
  color: #aaa;
}
</style>
